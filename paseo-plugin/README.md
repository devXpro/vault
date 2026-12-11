# vault Paseo plugin

A thin [Paseo](https://paseo.sh/docs/plugins) plugin for [`vaultd`](../docs/VAULTD.md), the receiver daemon of the
vault module. It holds no secret, never sees a login or a password, and never talks to the hub.

It does two things:

- **`vault_target(browserId)`**, an agent tool given to every Paseo agent when it opens. It returns the target string
  `paseo:<agentId>/<browserId>` that the `vault_login` tool of the hub's vault module expects, and tells `vaultd`
  (control socket op `target`) that this agent made it, with the agent's title. The agent id is the calling agent's
  own id as Paseo reports it, never an argument. `vaultd` fills only a target an agent made this way in the last 30
  minutes, so another assistant of the person cannot aim a login at this agent's tab, and the phone's confirmation
  names the agent ("Agent: <title>"). The tool does not check that the tab exists (the Paseo plugin API has no
  browser listing); `vaultd` checks it when it fills, so a wrong target fails safe with `target_gone`. `vaultd` fills
  in a tab of its own and then reloads the agent's tab.
- **A settings screen** (Settings, Plugins, Vault, the cog) over `vaultd`'s control socket: its status (paired or not,
  receiver name, hub, key fingerprint, online, last problem, recent logins), a Pair form (hub, name, code from the
  vault screen, and optionally the fingerprint the iPhone app shows for itself, so that only that phone's first login
  is trusted), Unpair, and the phone keys: trusted ones with **Forget**, ones trusted on first use with **Confirm**,
  and a refused one with **Replace** or **Add**, which need the first four characters of the fingerprint typed in
  (compare it with the iPhone app first). A pairing code is passed straight through to `vaultd` and is never stored
  or logged; the field is emptied when you press Pair.

The plugin's daemon side runs in a Paseo subprocess on the machine where `vaultd` runs and connects to
`~/Library/Application Support/vaultd/control.sock`. Set `VAULTD_SOCKET` (an absolute path) in the Paseo daemon's
environment if `vaultd` runs with another `--socket`.

## Install

Plugins are trusted code that runs with the daemon user's access, and this one sees every agent Paseo opens: install
a **reviewed revision**, never whatever the default branch holds today. Turn on **Enable plugins** under
**Settings, Plugins** on the Paseo host first (it is the global switch for every plugin). Then install from a checkout
of this repository at a release tag you read:

```sh
git -C /absolute/path/to/vault checkout <release-tag>      # a tag (or a commit) you reviewed
paseo plugin install /absolute/path/to/vault/paseo-plugin
paseo plugin ls                      # vault: running
```

or straight from the repository subfolder, pinned to the same tag or a full commit hash:

```sh
paseo plugin install github:devXpro/vault:paseo-plugin --ref <release-tag>
```

(`<release-tag>` is the release tag or full commit hash you reviewed.) Never install without `--ref`: that follows the
default branch. Prefer these commands to pasting a source into **Settings, Plugins, Plugin source**, which pins no
revision unless the screen asks for one. No `npm install` is needed to run it: Paseo supplies the plugin SDK, React,
React Native, TanStack Query and Zod. Requires Paseo 0.20 or later.

Agents that are already open get `vault_target` before their next prompt (Paseo reopens the session when it is idle);
new agents have it from the start. Update deliberately: read the changes of the next release, then install it again
with its tag (`--ref`), or check the tag out in your checkout and run `paseo plugin reload vault`. Read the
daemon-side log with `paseo plugin logs vault`.

## Develop

```sh
npm ci
npm run check        # typecheck, lint and tests
```

- `index.server.ts`: the tool, the `agent.open.before` hook and the five RPCs. `index.client.tsx`: the settings screen.
- `server/`: the control-socket client (`control.ts`), the RPC handlers (`rpc.ts`), the tool (`tool.ts`), the hook
  (`hook.ts`). `client/`: the screen. `shared/`: the RPC contracts, the target builder, the screen's texts.
- The hook never throws: a throwing `agent.open.before` hook fails the open of every agent. On any problem it returns
  the request unchanged. RPC handlers never throw either; they answer `{ running, error?, status? }`.
- Tests run against a fake `vaultd` on a real Unix socket in a temporary directory. They never touch a Paseo daemon.
