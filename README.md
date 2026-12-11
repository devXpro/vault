# vault

A [Family Hub](https://github.com/devXpro/family-hub) module that lets AI assistants log in to websites on a
person's behalf **without the model ever seeing the login or the password**.

- Logins are added from the person's iPhone only. Their secret parts are sealed to the phone's Secure Enclave key:
  the module stores them and cannot read them.
- Every use is approved on the phone with Face ID, at the moment an assistant asks. The phone re-seals that one login
  for one paired receiver.
- The receiver, `vaultd`, fetches the sealed login itself, opens it with a key that lives only for that login, checks
  that the browser tab is on the login's site, fills the form, sends it and wipes everything.
- Between logins nothing that can be opened without the phone is stored anywhere.

| Part | What | Where |
|---|---|---|
| `vault` | The hub module: logins, receivers, login requests, MCP tools, a public API for receivers, its screen | repo root (`hub-module.yaml`, `Dockerfile`, `cmd/vault`) |
| `vaultd` | The receiver daemon. Fill backends: a Paseo browser tab (Mac), a browser module's fill API (server, later) | `cmd/vaultd` |
| Paseo plugin | Thin: a settings screen for `vaultd` and the `vault_target` tool that names the calling agent's tab | `paseo-plugin/` |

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
```

- [docs/PROTOCOL.md](docs/PROTOCOL.md): records, MCP tools, the receiver API, `vaultd`, the plugin, the layout.
- [docs/THREATS.md](docs/THREATS.md): what each part sees, and what is and is not protected.
- [docs/VAULTD.md](docs/VAULTD.md): building and running `vaultd`, where it keeps things, how it is tested.
- [paseo-plugin/README.md](paseo-plugin/README.md): installing the Paseo plugin.

License: MIT.
