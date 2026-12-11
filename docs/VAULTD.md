# vaultd: build, run, operate

`vaultd` is the receiver of [PROTOCOL.md](PROTOCOL.md) §9. This page says how to build and run it, where it keeps
things, and how it is tested. The wire formats follow the hub's C2 contract (`pkg/contract/confirm` of family-hub),
imported as a Go module: keys are base64url of the 65-byte X9.63 point, fingerprints `confirm.Fingerprint`, key
statements `confirm.ReceiverKeyStatement`, envelopes `confirm.OpenEnvelope`.

## Build

```sh
go build -o vaultd ./cmd/vaultd                  # macOS, with cgo: Keychain and memory modes
CGO_ENABLED=0 go build -o vaultd ./cmd/vaultd    # anywhere: memory mode only
```

Sign the macOS binary with a stable identity (Developer ID) before it creates its Keychain item, see below.

## Commands

| Command | What it does |
|---|---|
| `vaultd pair --hub https://hub.example.com --name mac [CODE]` | Pairs. Without `CODE` it asks for it on the terminal (a code in argv shows in `ps` and the shell history; it is single use and valid 10 minutes). When a daemon runs, it pairs through its control socket; otherwise it pairs and stores the Keychain item itself. Prints the key fingerprint to compare with the phone's trust step. |
| `vaultd run [--backend paseo] [--paseo http://127.0.0.1:6767]` | The daemon. Unpaired, it waits for a pairing over its socket. |
| `vaultd run --mode memory [--state DIR]` | Memory mode (the server). The first start pairs from `VAULTD_HUB`, `VAULTD_NAME`, `VAULTD_PAIR_CODE` (removed from the environment at once); later starts re-pair with the ticket at once: the person approves on the phone (§8.7). |
| `vaultd status` | The running daemon's state, name, hub, fingerprint, online, pinned and refused device fingerprints, last error code, recent fills. |
| `vaultd trust-device "ABCD EFGH IJKL MNOP"` | Pins the device key whose envelope was refused (only that one). Compare with the fingerprint the iPhone app shows first. |
| `vaultd unpair` | Tells vault (best effort) and forgets the pairing. |
| `vaultd forget` | Forgets the pairing here only (vault keeps the receiver until it is revoked on the screen). |

Common flags: `--dir` (default `~/Library/Application Support/vaultd`), `--socket` (default `<dir>/control.sock`),
`--log-level info|debug`.

## Where things are

| What | Where | Secret |
|---|---|---|
| The pairing: hub, issuer, name, receiver id, capability, identity key (PKCS#8), pinned device keys | Keychain item, login keychain, generic password, service `vaultd`, account `<hub host>/<name>` | yes |
| Which item: hub, issuer, name, receiver id | `<dir>/config.json` (0600, directory 0700) | no |
| Control socket | `<dir>/control.sock` (0600) | no |
| Memory mode: hub, issuer, name, receiver id; the re-pair ticket | `<state>/state.json`, `<state>/ticket` (0600) | the ticket only asks the phone |
| Short-lived keys, envelopes, values | memory only, for one request | yes |
| The drop file of a Paseo fill | `<agent workspace>/.vaultd-drop/<random>.json` (0600, directory 0700 with a `.gitignore` of `*`), for well under a second | AES-GCM ciphertext; the key is only in the page function |
| Logs | stderr; under launchd `~/Library/Logs/vaultd/vaultd.log` | never a value, capability, ticket, code, key, envelope, URL or origin |

## The Keychain item and its access list

`vaultd` creates the item through Security.framework (cgo, `internal/vaultd/store/keychain_darwin.go`) with an access
list (`SecAccessCreate`) whose only trusted application is the `vaultd` binary itself
(`SecTrustedApplicationCreateFromPath(NULL)`). Another program of the same user that asks for the item gets the
system's prompt, not the data. Later writes (a pinned device) update the data and keep the access list.

macOS records the trusted application by its code signature's designated requirement:

- **Developer ID signed**: the requirement names the team and the identifier, so an updated `vaultd` signed the same
  way keeps access without a prompt.
- **Unsigned or ad-hoc signed** (a local `go build`; Go's linker ad-hoc signs on Apple silicon): the requirement is the
  binary's hash. After every rebuild macOS asks "vaultd wants to use your confidential information stored in vaultd in
  your keychain". "Always Allow" trusts the new build; "Deny" leaves `vaultd` unpaired with `last_error: store`. Under
  launchd the prompt appears in the user's session; until someone answers, the daemon waits.

These APIs are deprecated but are the only way to set an access list on the file-based login keychain; the data
protection keychain needs an entitlement, so a signed and entitled build (and a Secure Enclave identity key) is later
hardening.

## The hub string

`--hub` is the address `vaultd` calls. Key statements and envelopes are bound to the hub's public URL (`HUB_ISSUER`),
which vault names in its pair answer (`hub`); `vaultd` keeps that value as the pairing's `issuer` and uses it for
everything it signs or checks. The two may differ (a hub reached through another name); a pairing made before the
answer carried `hub` falls back to the typed address.

## Logs

INFO: state changes, request ids, outcome and detail codes, key ids, fingerprints, receiver ids. DEBUG adds the Paseo
backend's step outcomes. The page functions' text, snapshots and Paseo's error texts are never logged.

## Tests

```sh
go test -race ./...
golangci-lint run ./...
VAULTD_KEYCHAIN_TEST=1 go test ./internal/vaultd/store -run TestKeychainItems   # the real login keychain, opt-in
```

Two layers. `internal/interop` runs the real `vaultd` daemon against the real vault module (its HTTP handler and core,
with the hub's signed public header in a thin shim) and a simulated phone: pairing, a whole login, a quick restart
and a clone. Everything else runs against fakes: `internal/vaultd/vaulttest` (vault's receiver API, which also plays the phone with
`confirm.SealEnvelope`) and `internal/vaultd/backend/paseo/paseotest` (Paseo's agent MCP endpoint and a simulated login
page that decrypts the drop file as the page function does). No test calls the real Paseo daemon or opens a browser.
`TestNoLeak` runs whole logins with a marker password and looks for it in the logs, every body sent to vault, every
Paseo tool argument, the status and every file left behind.
