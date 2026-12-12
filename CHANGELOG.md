# Changelog

## [Unreleased]

### vaultd

- **Pairing v2.** `vaultd pair --hub URL` (or the plugin's Connect) shows a code, the new identity key's fingerprint,
  and the same code as a QR code; the person scans or types it in the Family Hub app and approves once with Face ID.
  The receiver's name is the computer's name; nothing is typed on the Mac. It needs a vault module with pairing v2:
  **`vaultd` 1.1 no longer speaks the v1 `pair` op, and an older `vaultd` cannot pair with vault 1.1: update both.**
  Existing pairings keep working.
- **One pinned phone.** `vaultd` pins the key of the phone that approved the pairing and refuses envelopes from any
  other key (`device_changed`: pair again). No pinning on first use, no unconfirmed or expected devices;
  `vaultd trust-device`, `vaultd forget-device` and the socket ops `trust_device`, `forget_device` are gone, as are
  `pair`'s `--name`, `--device` and code argument. A pairing made by 1.0 keeps the phones its logins pinned.
- **Status for the plugin.** The control socket's `status` is now exactly `state` (now also `pairing`), `mode`,
  `version`, `hub`, `name`, `fingerprint`, `online`, `pairing` (code, QR code as a base64 PNG, expiry, phase),
  `last_error` and `recent` (with each login's alias); new ops `pair {hub}` (answers `{}`) and `pair_cancel`. The hub stays in
  `config.json` after an unpair. A Keychain denial shows as `keychain_denied`.
- **Child mode.** `vaultd run --parent-watch` exits cleanly when its stdin closes (the Paseo plugin runs it as a
  child).
- **Calmer polling.** No poll at once while vault repeats the envelope of a fill still running (the cause of the
  `rate_limited` polls seen right after a fill), at least 1 s after a poll with events, one limiter for all calls (a
  burst of 8, then one every 3 s, at most 19 a minute), and a 429's `Retry-After` honoured (at least 2 s, backing off
  to 30 s with jitter).
- Memory mode: the first start pairs with `VAULTD_HUB` (the code goes to the log and the status); `VAULTD_NAME` and
  `VAULTD_PAIR_CODE` are gone. The pinned phone is kept in `state.json`; a re-pair pins the phone that approved it
  when vault's answer names it (`wire.RepairAnswer.Device`, new), else keeps the pin.
- New dependency: `rsc.io/qr` v0.2.0 (BSD-3-Clause, pure Go, vendored) draws the QR code.

## [1.0.0] - 2026-12-12

The first release: an AI agent logs in to a website for a person without the model ever seeing the login or the
password, and every use is approved on the person's iPhone with Face ID.

- **The Family Hub module `vault`** (needs family-hub v1.10.0 or later): records sealed to the person's iPhone (the hub
  and the module can't read them), added from the iPhone only through a form with AutoFill; aliases (the site's domain
  by default); `recent`; the screen in the hub's 14 languages; MCP tools `vault_aliases`, `vault_login`, `vault_wait`,
  `vault_reveal` whose answers never reveal whether a record exists; confirmations with a code shown in the chat and on
  the phone; the receiver API on the module's public sub-path (pairing by a one-time code, short-lived keys signed by
  the receiver's identity key, a tripwire for cloned receivers).
- **`vaultd`**, the receiver daemon: fetches its envelope after the person's approval, opens it with a short-lived key,
  fills the login form in a tab of its own, checks where the form posts, submits, clears every field it filled and
  reports only the outcome. The Paseo backend for the Mac; pairing state in the macOS Keychain (readable only by
  `vaultd`) or in memory only. `make sign` builds it with the hardened runtime.
- **The Paseo plugin** (`paseo-plugin/`): the `vault_target` tool for every Paseo agent and a settings screen to pair
  and check `vaultd`.
- **Docs:** `docs/PROTOCOL.md`, `docs/THREATS.md` (including what it cannot protect against: an agent with a shell can
  take the one login the person approves for it), `docs/VAULTD.md`.

[1.0.0]: https://github.com/devXpro/vault/releases/tag/v1.0.0
