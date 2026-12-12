# Changelog

## [Unreleased]

- **Paseo plugin 1.1.0:** installs in a couple of clicks and sets everything up. It builds `vaultd` from the checkout
  it sits in (vendored modules; Apple's Command Line Tools, with an Install button when missing; the Mac's Go, or the
  official Go archive downloaded with a pinned checksum), signs it ad hoc with the hardened runtime, rebuilds only when
  the sources or the plugin's version change, and runs it as its child (`run --parent-watch`), restarting it when it
  exits; a `vaultd` that already answers on the control socket is used instead. The settings screen is one compact
  card per state: preparing, not paired (hub address and Connect), pairing (a QR, the code, a countdown, Cancel),
  paired (online, the last login, Unpair and details under "⋯"); problems are one sentence with their fix; English,
  Russian and Ukrainian. Gone: the name, code and phone fingerprint fields and the phone keys block. RPCs:
  `vault.status`, `vault.pair {hub}`, `vault.pair_cancel`, `vault.unpair`, `vault.install_clt`, `vault.rebuild`. It
  needs the `vaultd` of this release (pairing v2, `--parent-watch`) and Paseo 0.20.3 or later.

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
