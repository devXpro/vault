# vault Paseo plugin

A [Paseo](https://paseo.sh/docs/plugins) plugin for [`vaultd`](../docs/VAULTD.md), the receiver daemon of the vault
module. It holds no secret, never sees a login or a password, and never talks to the hub.

It does three things:

- **Builds and runs `vaultd`** from the checkout it sits in, so nobody runs a binary someone else built (below).
- **`vault_target(browserId)`**, an agent tool given to every Paseo agent when it opens. It returns the target string
  `paseo:<agentId>/<browserId>` that the `vault_login` tool of the hub's vault module expects, and tells `vaultd`
  (control socket op `target`) that this agent made it, with the agent's title. The agent id is the calling agent's
  own id as Paseo reports it, never an argument. `vaultd` fills only a target an agent made this way in the last 30
  minutes, so another assistant of the person cannot aim a login at this agent's tab, and the phone's confirmation
  names the agent. `vaultd` checks that the tab exists when it fills (`target_gone` otherwise). It fills in a tab of
  its own; after the login (or when the site asks for a one-time code) it closes the agent's login tab and hands the
  agent its own tab instead, which `vault_wait` names and `browser_list_tabs` shows.
- **A settings screen** (Settings, Plugins, Vault, the cog): one compact card for the state `vaultd` is in.
  - **Preparing:** one line ("Building vaultd from source…") with at most one button (Install the Command Line Tools,
    or Retry after a failed build).
  - **Not paired:** the hub's address (filled in after the first time) and **Connect**.
  - **Pairing:** "On your iPhone, open Vault → Connect a computer and point the camera at this code.", a QR code and
    the same code as text (20 pt Menlo, four groups of four), what it waits for and a countdown, and **Cancel**.
  - **Paired:** online or offline, the hub and this Mac's name, the last login, and **⋯** with Disconnect and the details
    (this Mac's key fingerprint, the pinned phone's key fingerprint when `vaultd` reports it, versions, log path). The
    phone's fingerprint is the one in the Family Hub app's device list: compare them once after pairing.
  - A problem is one sentence with its fix ("macOS asks for the keychain: click Always Allow"). The screen follows
    Paseo's language: English, Russian or Ukrainian.

## Install

Plugins are trusted code that runs with your user's access, and this one sees every agent Paseo opens: install a
**release tag you reviewed**, never whatever the default branch holds today.

1. Paseo, **Settings, Plugins**: turn on **Enable plugins** (the global switch for every plugin).
2. Add the plugin: paste `github:devXpro/vault:paseo-plugin` as the plugin source and choose the release tag (for
   example `v1.1.7`) as its revision, or in a terminal:

   ```sh
   paseo plugin install github:devXpro/vault:paseo-plugin --ref v1.1.7
   ```

   Never install without a tag (`--ref`): that follows the default branch. Paseo checks out the whole repository; the
   plugin needs it, because it builds `vaultd` from `cmd/`, `internal/` and `vendor/` beside it. No `npm install` is
   needed: Paseo supplies the plugin SDK, React, React Native, TanStack Query and Zod. Requires Paseo 0.20.3 or later.
3. Open **Settings, Plugins, Vault** and pair (below).

Agents that are already open get `vault_target` before their next prompt; new agents have it from the start. Update
deliberately: read the next release's changes, then install it again with its tag. The plugin's own log:
`paseo plugin logs vault`.

### What the first start does

- **Build.** The plugin checks the checkout (`go.mod` names `github.com/devXpro/vault`, `cmd/vaultd` exists) and
  hashes its sources (`go.mod`, `go.sum`, `vendor/modules.txt`, `cmd/`, `internal/` without tests). When
  `~/Library/Application Support/vaultd/bin/vaultd` was built from the same sources and plugin version, it starts at
  once. Otherwise it builds:
  - **Apple's Command Line Tools** (for cgo: the Keychain). Missing: the screen shows **Install**, which opens Apple's
    installer (`xcode-select --install`); the build goes on by itself once they are in.
  - **Go, and which one is used**: the first Go of version 1.21 or later that the plugin finds, looking in Paseo's
    PATH, then Homebrew, go.dev's installer, MacPorts and the plugin's own directory. That Go then switches itself
    (`GOTOOLCHAIN=auto`) to the toolchain `go.mod` names (`toolchain go1.27.5`), fetched from the Go proxy and verified
    against Go's checksum database (`sum.golang.org`); the binary is built by go1.27.5, whatever Go was found first.
    None found: the plugin downloads the official `go1.27.5.darwin-<arm64|amd64>.tar.gz` from go.dev, checks it against
    the SHA-256 pinned in `server/builder.ts`, and keeps it in `~/Library/Application Support/vaultd/go/`. The build
    log's `go ...` line names the Go that was found.
  - **A build that ignores your Go settings.** The `go` command runs with `GOENV=off` (your `go env` file is not read),
    `GOWORK=off` (no `go.work` of a parent directory), `GOFLAGS=-mod=vendor`, and the default `GOPROXY` and
    `GOSUMDB`. Nothing of Paseo's or your shell's environment reaches it: not `GOFLAGS`, `GOPROXY`, `GOSUMDB=off`,
    `CGO_CFLAGS` or `CGO_LDFLAGS`.
  - `go build -mod=vendor -trimpath` (the modules come from `vendor/`, nothing else is downloaded), then an ad hoc
    signature with the hardened runtime (`codesign --sign - --options runtime --identifier vaultd`), checked, and
    moved into place. The log: `~/Library/Logs/vaultd/build.log`.
- **The Keychain.** Every build has a new signature, so after each update macOS asks once whether `vaultd` may use its
  Keychain item: click **Always Allow**.
- **Run.** The plugin runs `vaultd run --backend paseo --paseo <Paseo's address> --paseo-home <Paseo's home> --parent-watch` as its child, with
  its output in `~/Library/Logs/vaultd/vaultd.log`. `vaultd` stops when the plugin stops (it watches the pipe the
  plugin holds) and is started again, after a growing pause, when it exits. Paseo's address comes from `PASEO_LISTEN`
  or `daemon.listen` in Paseo's config (a loopback TCP address; anything else means `127.0.0.1:6767`). From that
  config the plugin reads only that and its own directory (`plugins.vault.path`). Paseo's home is `PASEO_HOME` (an
  absolute path) or `~/.paseo`; `vaultd` reads Paseo's local credential from it itself during a fill (Paseo 0.21 needs
  it), so the child's environment carries nothing of Paseo's. After `paseo plugin update` Paseo restarts the plugin
  before it writes the new checkout's path: the builder looks again every 500 ms for up to 10 s before it says the
  plugin's files were not found.
- **Another vaultd.** When a `vaultd` already answers on the control socket (an older LaunchAgent, or one started in a
  terminal), the plugin uses it and starts none. To let the plugin run it, remove the LaunchAgent:
  `launchctl bootout gui/$(id -u)/<its label>` and delete its plist from `~/Library/LaunchAgents`.

`VAULTD_SOCKET` (an absolute path) in Paseo's environment moves the control socket; the plugin passes it to its child
as `--socket`.

### Pair

1. **Settings, Plugins, Vault**: type your hub's address (`https://hub.example.com`) and press **Connect**. This Mac
   names itself after its computer name.
2. The screen shows a QR code and a code. On the iPhone: the Family Hub app, **Vault**, **Connect a computer**: scan
   the QR (or type the code), then Face ID. The phone checks the Mac's key against what it scanned, and both remember each other.
3. The screen shows **Paired**. Every login from then on is "Log in to X? code" and Face ID on the phone.

**⋯, Disconnect** makes the vault forget this Mac. If the phone's key changes (a new phone, a Face ID reset), `vaultd`
refuses its logins and the screen offers **Connect again**.

## Develop

```sh
npm ci
npm run check        # typecheck, lint and tests
```

- `index.server.ts`: the runtime (builder and child), the tool, the `agent.open.before` hook and the six RPCs
  (`vault.status`, `vault.pair {hub}`, `vault.pair_cancel`, `vault.unpair`, `vault.install_clt`, `vault.rebuild`).
  `index.client.tsx`: the settings screen.
- `server/`: the builder (`builder.ts`, `digest.ts`, `exec.ts`), the child (`supervisor.ts`), both together
  (`runtime.ts`), paths and Paseo's config (`paths.ts`), the control-socket client (`control.ts`), the RPC handlers
  (`rpc.ts`), the tool (`tool.ts`), the hook (`hook.ts`). `client/`: the screen and its translations (`client/i18n`).
  `shared/`: the RPC contracts, the screen's states (`view.ts`), the target builder, the version.
- The hook never throws: a throwing `agent.open.before` hook fails the open of every agent. RPC handlers never throw
  either.
- Tests run against a fake `vaultd` on a real Unix socket and a fake build environment (a scratch home, a fake
  `xcode-select`, `go`, `codesign`, `tar` and download, a fake child). They never touch a Paseo daemon, never build
  for real and never download anything.
