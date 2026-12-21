# vault

A [Family Hub](https://github.com/devXpro/family-hub) module that lets AI assistants log in to websites on a
person's behalf **without the model ever seeing the login or the password**.

- Logins are added from the person's iPhone only. Their secret parts are sealed to the phone's Secure Enclave key:
  the module stores them and cannot read them.
- Every use is approved on the phone with Face ID, at the moment an assistant asks. The phone re-seals that one login
  for one paired receiver.
- The receiver, `vaultd`, fetches the sealed login itself, opens it with a key that lives only for that login, fills
  the form in a browser tab of its own on the login's site, checks where the form goes, sends it, empties every field
  it filled and wipes everything.
- Between logins nothing that can be opened without the phone is stored anywhere.

"The model never sees the password" holds against a model that uses browser and vault tools. An agent that can run
code on the Mac (a Paseo coding agent with a shell) can take the one login the person approves for it, if a page
turns it against the person: approve logins for such agents only for tasks you started yourself, and allow macOS's
Keychain prompt for `vaultd` only right after an update you made (the plugin's build is signed ad hoc; `make sign`
gives a stable Developer ID signature). [docs/THREATS.md](docs/THREATS.md) §1 and 4.19 say what holds and what does not.

| Part | What | Where |
|---|---|---|
| `vault` | The hub module: logins, receivers, login requests, MCP tools, a public API for receivers, its screen | repo root (`hub-module.yaml`, `Dockerfile`, `cmd/vault`) |
| `vaultd` | The receiver daemon. Fill backend: a Paseo browser tab (Mac) | `cmd/vaultd` |
| Paseo plugin | Builds `vaultd` from this checkout and runs it, pairs it with a QR on a compact screen, and gives agents the `vault_target` tool that names the calling agent's tab | `paseo-plugin/` |

A receiver declares a mode when it pairs: `keychain` (`vaultd` on a Mac, its identity in a Keychain item), `memory`
(`vaultd` keeping nothing sealed, e.g. in tests: it re-pairs after a restart, with the person's approval) or `sealed`
(a receiver on a server that keeps its identity sealed at rest, such as the Family Hub browser module's main process,
one receiver per person: no re-pair ticket, no re-pair, the same receiver across restarts and updates).
[docs/PROTOCOL.md](docs/PROTOCOL.md) §8.10 and [docs/THREATS.md](docs/THREATS.md) 4.17 say what that means.

## Quick start (v1.1)

1. **The hub.** Install the `vault` module on your Family Hub (a release with trust confirmations and QR scan fields)
   and the current Family Hub app on your iPhone. Connect your assistant to the vault through the hub's connector
   button (Claude: one connector per Claude account); that is where `vault_login` and `vault_wait` come from.
2. **The Mac.** In Paseo (0.20.3 or later): Settings, Plugins, turn plugins on and add
   `github:devXpro/vault:paseo-plugin` at a release tag you reviewed (`v1.1.0`), never the default branch
   ([paseo-plugin/README.md](paseo-plugin/README.md)). The plugin builds `vaultd` from that checkout and runs it; the
   first time it may ask to install Apple's Command Line Tools (**Install**), and macOS asks once whether `vaultd` may
   use its Keychain item (**Always Allow**; again after each update).
3. **Pair, once.** Settings, Plugins, Vault: type the hub's address and press **Connect**. The screen shows a QR code
   and a code. On the iPhone: **Vault**, **Connect a computer**, scan the QR (or type the code), Face ID. The phone
   checks the Mac's key against what it scanned; the Mac names itself after its computer name. Nothing else to confirm, ever.
4. **Add a login** on the iPhone: **Vault**, **Add** (AutoFill fills the login and the password from your password
   manager).
5. **Use it.** An agent opens the site's login page in its Paseo tab, gets its target with `vault_target`, and calls
   `vault_login` with the login's alias, the Mac's name and the target. The phone shows "Log in to X?" with the code
   the agent shows in chat; Face ID, and `vaultd` fills the form. `vault_wait` tells the agent which tab is now logged
   in, and to log out when it is done.

## Develop

Status: the module (`cmd/vault`, `internal/core`, `internal/server`, `internal/store`), `vaultd` (`cmd/vaultd`,
`internal/vaultd`) and the plugin are implemented. The module needs a hub with module forms, `seal: device` and
confirmations (family-hub stage 2). `vault` and `vaultd` share one copy of `internal/wire` and `internal/origin`.

From the repository root:

```sh
make test          # go test -race ./...: unit and handler tests, and internal/interop (the real vaultd against the real module); no Docker
make integration   # adds the Mongo store suite in a throwaway mongo:8.0 container
make lint          # golangci-lint
make vendor        # after a dependency change (the image builds from vendor/)
make check FAMILY_HUB=<family-hub checkout>   # hubctl module check: static rules, docker build, conformance
make pagetest      # vaultd's page functions against fake sites in a headless Chromium (Node, Playwright's headless shell and chromium)
make sign SIGN_IDENTITY="Developer ID Application: …"   # vaultd with the hardened runtime (runs codesign)
```

- [docs/PROTOCOL.md](docs/PROTOCOL.md): records, MCP tools, the receiver API, `vaultd`, the plugin, the layout.
- [docs/THREATS.md](docs/THREATS.md): what each part sees, and what is and is not protected.
- [docs/VAULTD.md](docs/VAULTD.md): building and running `vaultd`, where it keeps things, how it is tested.
- [paseo-plugin/README.md](paseo-plugin/README.md): installing the Paseo plugin (from a reviewed tag, never the default
  branch).

License: MIT.
