# vault protocol v1

This document specifies the `vault` hub module, its receiver daemon `vaultd` and the thin Paseo plugin. It was
written before the code and has been brought in line with what was built: where the first draft and the hub's
contract differed, the contract won and the text here says what the code does. The threat model is in
[THREATS.md](THREATS.md); building and running `vaultd` is in [VAULTD.md](VAULTD.md).

Words: **MUST**, **MUST NOT**, **SHOULD** as in RFC 2119. "The hub contract" is the family-hub
`docs/CONTRACT.md`. "C1" is the hub's stage-1 contract (module forms, document actions, autofill hints); "C2" is the
hub's stage-2 contract (device keys, device-sealed values, `confirm` items, bundles, envelopes, TOFU pinning), Go
package `github.com/devXpro/family-hub/pkg/contract/confirm`. Everything cryptographic here is that package's
function: vault and `vaultd` import it and reimplement none of it. Where this document needs something from C1 or C2
it lists it in [§12](#12-requirements-on-the-hub); when C1 or C2 fix a detail differently (a field name, an
encoding), theirs wins.

Contents: [1 parties](#1-parties-and-one-login-end-to-end) · [2 layout](#2-repository-layout) ·
[3 formats](#3-identifiers-encodings-and-crypto) · [4 records](#4-records) · [5 screen](#5-the-vault-screen) ·
[6 MCP tools](#6-mcp-tools) · [7 login requests](#7-login-requests) · [8 receiver API](#8-receiver-api) ·
[9 vaultd](#9-vaultd) · [10 Paseo plugin](#10-paseo-plugin) · [11 manifest](#11-manifest) ·
[12 hub requirements](#12-requirements-on-the-hub) · [13 live checks](#13-live-checks)

## 1. Parties and one login, end to end

| Party | Holds | Never holds |
|---|---|---|
| Assistant (a Paseo agent, Claude, ChatGPT) | aliases, request ids, codes, the target string | a login, a password, a capability, any key |
| Hub | routing, the person's devices and their public keys, `confirm` items and results | plaintext record values (only ciphertext passes) |
| `vault` | records (metadata + a bundle sealed to the phone), receivers (public keys, capability hashes), requests | anything that opens a bundle or an envelope |
| Phone (Family Hub app) | the Secure Enclave keys, pinned receiver identity keys | — (it is the root of trust) |
| `vaultd` | its identity key, its capability, a short-lived key per login, the opened values for the seconds of one fill | records at rest |
| Browser tab (`vaultd`'s own, for the fill) | the values while the form is filled and sent, then the site's session (handed to the agent after a login: the agent's login tab is closed and this tab stays) | — |

```
agent ──1 vault_login(alias|site, receiver, target)──▶ hub /mcp/vault ──▶ vault           ◀─ {request_id, code}
vault ──2 key_needed (long poll answer)──────────────────────────────────▶ vaultd
vaultd ─3 short-lived key, signed by its identity key ──▶ hub /api/vault/public/v1/key ──▶ vault
vault ──4 confirm item with a bundle (outbox)──▶ hub ──push──▶ phone: Face ID, verify, re-seal
phone ──5 decision + envelope──▶ hub ──POST /hub/v1/notify/result──▶ vault (stores the envelope, cannot open it)
vault ──6 envelope (long poll answer)──▶ vaultd: open, check, fill in its own tab, send, empty, wipe, hand that tab to the agent
vaultd ─7 report {outcome}──▶ vault
agent ──8 vault_wait(request_id)──▶ "Logged in … Log out of the site when you are done."
```

The assistant shows the request's `code` in its chat; the phone shows the same code. The person approves only when
they match.

**One sign-up, end to end (v1.4).** `vault_signup` (§6.7) creates the login of a new account: the receiver checks the
agent's own tab first, then the phone makes the password and the record, and the receiver fills the sign-up form in
that tab (§7.4):

```
agent ──1 vault_signup(site, login, receiver, target)──▶ hub ──▶ vault          ◀─ {request_id, code}
vault ──2 key_needed {mode: signup, site, login}──▶ vaultd: the pre-check of the agent's tab (no value exists yet)
vaultd ─3 key {mode: signup, rules} ──▶ vault          (or a report: wrong_site, no_signup_form, …; then nothing more)
vault ──4 confirm item with a mint (form add: login given, password to make, site and alias bound)──▶ hub ──▶ phone
phone ──5 Face ID; makes the password; seals the new bundle to itself, the values to vaultd's key──▶ hub ──▶ vault
vault ──6 the phone's bundle becomes a record, in the same write that hands the envelope to vaultd
vaultd ─7 fills the login and the new password in the agent's own tab, sends the form, empties the fields; report
agent ──8 vault_wait(request_id)──▶ "Registered … Saved in the owner's vault as <alias>."
```

For a sign-up the login is the assistant's own input: it passes the hub in clear (the tool call, `key_needed`, the
mint item) and vault keeps it until the request ends. The password never does: the phone makes it, and only the
bundle (sealed to the phone) and the envelope (sealed to the receiver's short-lived key) carry it.

## 2. Repository layout

One public repository, one Go module `github.com/devXpro/vault`, plus the plugin in its own folder.

```
vault/
├── README.md  LICENSE  Makefile  hub-module.yaml  Dockerfile  .dockerignore  icon.png  .golangci.yml
├── go.mod  go.sum  vendor/           # github.com/devXpro/vault; requires github.com/devXpro/family-hub (pkg/contract)
│                                     #   and rsc.io/qr (vaultd's QR code); vendored, so vaultd builds offline
├── cmd/
│   ├── vault/main.go                 # the hub module (the only binary in the Docker image)
│   └── vaultd/main.go                # the receiver daemon: run | pair | status | unpair | forget | version
├── fill/                             # public: the fill engine of both receivers behind a 7-operation Driver, and
│                                     #   its page functions js/*.js (embedded); pagetest/ runs them in a headless
│                                     #   Chromium (make pagetest)
├── internal/
│   ├── wire/                         # shared: receiver API types, request signing, ids (§8)
│   ├── origin/                       # shared: site text → origins, default alias, matching, page origin (§4.4)
│   │   └── testdata/vectors.json     #   the vectors both binaries are tested against
│   ├── core/                         # vault: records, receivers, requests, MCP tool logic, tab, forms, outbox, results
│   ├── crypt/                        # vault: per-account data keys under HUB_KEK
│   ├── store/                        # vault: Mongo and memory storage (storetest suite)
│   ├── testmongo/                    # vault: a throwaway mongo:8.0 for the integration tests
│   ├── server/                       # vault: HTTP doors (MCP, hub endpoints, forms, public receiver API)
│   ├── interop/                      # tests: the real vaultd against the real module and a simulated phone
│   └── vaultd/
│       ├── api/                      # the client of the receiver API
│       ├── store/                    # keychain_darwin.go (cgo, Security.framework), memory.go
│       ├── envelope/                 # opening and checking an envelope
│       ├── control/                  # the local control socket for the plugin
│       ├── daemon/                   # pairing v2, the pinned phone, the pull loop, keys, fills, reports, re-pair
│       ├── qrcode/                   # the pairing code as a QR code (PNG for the plugin, text for the terminal)
│       ├── vaulttest/                # a fake vault for vaultd's tests
│       └── backend/
│           ├── backend.go            # the Backend interface
│           ├── paseo/                # the Paseo tab backend: the fill engine over a driver of Paseo's agent MCP
│           │                         #   endpoint (paseotest/: a fake of that endpoint)
│           └── browsermodule/        # stage 4: interface stub only
├── deploy/launchd/vaultd.plist       # LaunchAgent template (optional since v1.1: the plugin runs vaultd as its child)
├── paseo-plugin/                     # TypeScript (§10): builds vaultd from this checkout, runs it, pairs it
└── docs/PROTOCOL.md  docs/THREATS.md  docs/VAULTD.md
```

- The hub builds the repository root as the Docker build context; the `Dockerfile` builds `./cmd/vault` only, from
  `vendor/` (`CGO_ENABLED=0`, distroless static, `USER 65532:65532`). `.dockerignore` drops `paseo-plugin/`, `deploy/`
  and `docs/`.
- `vaultd` is built on the Mac with cgo (Keychain) and, elsewhere (tests), statically without it (`CGO_ENABLED=0`
  gives the memory store only).
- `internal/wire` and `internal/origin` are the only code both binaries share: there is one copy of each. Origin
  parsing is pinned by `internal/origin/testdata/vectors.json` (`parse`, `alias` and `allowed` cases); the JSON shapes
  of the receiver API by `internal/wire/wire_test.go` (the browser module, a receiver of its own, §8.10, keeps copies
  of both packages and runs the same vectors and shapes); and `internal/interop` runs the two real halves against each
  other (pairing v2 with the phone's check of the code, a denied and an expired pairing, a restart during a pairing,
  direct logins with the hand-over tab, a quick restart and its re-pair, an envelope from another phone, a clone).

## 3. Identifiers, encodings and crypto

| Thing | Format |
|---|---|
| Record id | `rec_` + 22 base64url characters (16 random bytes). Internal; never shown to an assistant. |
| Receiver id | `rcv_` + 22 base64url characters. One per pairing **generation**: a re-pair makes a new id (§8.7). |
| Request id | `lr_` + 22 base64url characters. |
| Receiver name | `^[a-z][a-z0-9-]{0,31}$`, unique among the person's receivers that are not revoked. vault makes it at pairing from the receiver's suggestion (the computer's name), with `-2`, `-3`… when taken (§8.3); nobody types it. |
| Alias | `^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$`, unique per person, never `recent` (reserved). |
| Request code | 4 decimal digits, unique among the person's open requests. Not a secret: a match check for the person. |
| Pairing code | The receiver's identity key's fingerprint without spaces: 16 characters of RFC 4648 base32 (`A`–`Z`, `2`–`7`), 80 bits (`wire.PairCode`, `wire.PairCodeSyntax`). The receiver shows it `XXXX XXXX XXXX XXXX` and as a QR code of the 16 characters. Not a secret: it names a public key. Input is normalised (`wire.NormCode`): spaces, dashes and line breaks removed, upper case, the digits `0` and `1` read as `O` and `I` (base32 has neither digit, so a generated code never changes). |
| Capability | 32 random bytes, base64url without padding (43 characters). vault stores only its SHA-256. |
| Re-pair ticket | 32 random bytes, base64url (43 characters). vault stores only its SHA-256. |
| Target | `^[a-z][a-z0-9]{0,15}:[A-Za-z0-9._:/-]{1,200}$`. Opaque to vault. Paseo: `paseo:<agentId>/<browserId>` (§10). |

Encodings: base64url means RFC 4648 §5 without padding unless stated. Times on the wire are Unix seconds (integers).
JSON is UTF-8; unknown fields are ignored everywhere (additive changes only).

Crypto (C2's, `pkg/contract/confirm`; none of it is reimplemented here):

| Thing | Format |
|---|---|
| Keys on the wire | P-256, base64url of the **65-byte uncompressed point** (X9.63, CryptoKit's `x963Representation`): `pair_start.pub`, `pair_wait.pub`, `repair.pub`, `key.pub`, the `device` of a pairing, the confirm item's receiver `identity` and `key`. Not SPKI. `confirm.PublicKey`, `confirm.DecodeKey`. |
| Signatures | ECDSA P-256 over SHA-256 of the message, raw `r‖s`, 64 bytes, base64url (`confirm.Sign`, `confirm.Verify`). |
| Message framing | Every signed or bound message is a **Tuple**: each field a 4-byte big-endian length then its bytes, the first field a label. There is no JSON canonicalisation anywhere. The one exception is the receiver API's own signed body (§8.1), which signs the base64url text of the payload. |
| Receiver identity key | ECDSA P-256. One per receiver generation. |
| Short-lived key | P-256 key agreement, a fresh one per login request and round, private part in memory only. Envelopes to it are HPKE (RFC 9180) base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, single-shot (`crypto/hpke`, Go 1.26+). |
| `kid` | `confirm.KID(pub)`: base64url of SHA-256(65-byte key)[:16], 22 characters. Derived, never chosen. vault refuses a `key` whose `kid` differs. |
| Fingerprint | `confirm.Fingerprint(pub)`: SHA-256(65-byte key)[:10] in RFC 4648 base32 (A–Z, 2–7), shown `XXXX XXXX XXXX XXXX`. `vaultd`, vault's screen and the phone all call this one function; without its spaces it is the pairing code (§8.3). `vaultd` refuses a `pair_wait` or `repair` answer whose fingerprint is not its key's. |
| Key statement | `confirm.ReceiverKeyStatement(hub, "vault", rcv, pub, not_after, req)` = Tuple(`fh-receiver-key/v1`, hub, module, receiver id, the key (65 raw bytes), `not_after` in decimal, nonce), signed by the identity key. The nonce is the **request id**; the round is not in the statement (two rounds differ by the key itself). vault checks it with `confirm.Verify` before using the key and puts exactly the same fields in the confirm item's `bundle.receiver` (`id`, `name`, `identity`, `key`, `key_exp` = `not_after`, `key_nonce` = request id, `key_sig`); the phone runs `confirm.CheckReceiverKey`. The phone accepts a statement only when it has not expired and expires at most 1 h ahead. |
| `hub` | The hub's public URL, `$HUB_ISSUER`, no trailing slash. Bound into every statement, bundle and envelope. vault tells `vaultd` the exact string in the `pair_start` and `pair_wait` answers (`hub`, §8.2); `vaultd` keeps it as the pairing's `issuer` and uses it for everything it signs or checks. The address typed at pairing is only used to reach the hub. |
| Bundle | `dsealed.v2.<kid>.<b64url ct>.<b64url sig>`, at most 3072 characters. Plaintext `{"v":1,"values":{…},"bound":{…}}` (≤ 2048 bytes), padded to a multiple of 256. `values` holds every device-sealed field with a value (`login`, `password`); `bound` holds **every text field of the submission** (`site`, `alias`, `hint`), authenticated. Bound to hub, module, account, person, **form** and kid, so a bundle of one form or person cannot be used for another. `sig` (family-hub FX-M1) is made by the phone's own **bundle key** (never registered, never leaves the phone) over `confirm.BundleStatement` (the binding and the SHA-256 of the ciphertext): the phone opens only bundles it signed itself, so nobody who holds its public agree key (the hub, a module) can make it re-seal values of their own. The signature does not bind which record a bundle is stored under: vault binds that through `expect` (`site` and `alias`, §7.2). vault keeps the string byte for byte. |
| Envelope | `fhenv.v1.<kid of the short-lived key>.<b64url ct>`, at most 6144 characters; plaintext JSON ≤ 4096 bytes. HPKE info binds hub, module, receiver id, kid and the confirm item id (`vault:<request id>`). The plaintext carries `values`, `bound`, `context`, `confirm`, `request`, `approved_at`, the device's signing key `device_pub` and its signature over all of it (H11). `confirm.OpenEnvelope` verifies the signature. |
| Decision | The phone signs `Tuple(fh-confirm-decision/v1, request hash, state, reason, device key, decided_at ms, SHA-256(envelope))`; vault checks an approval with `confirm.VerifyAnswer`. Denials may be unsigned. A decision of a **mint** is `fh-confirm-decision/v2`: the same fields and then SHA-256 of the bundle string, for every state. |
| Mint (v1.4) | A `confirm` item may carry `mint` instead of `bundle` (family-hub `docs/CONTRACT.md`, "Confirmations"): `{form, values, generate, bound, receiver, context}`. After Face ID the phone makes each `generate` value (`confirm.Generate`: rejection sampling from a CSPRNG, at least 12 characters unless the site caps lower, at least 8), seals them with `values` and the `bound` texts as a new bundle of `form` sealed to itself, exactly as a submission of that form, returns that bundle in the result's `confirm.bundle`, and seals the same values into the envelope. The request hash covers the whole mint; the hub delivers a mint only to phones that list `mint` in their `confirm_features`. |
| Sign-up key | `SignKey` of a sign-up request and record: hex SHA-256 of `Tuple("vault-signup/v1", origin, login)`. It tells a later sign-up of the same site and login (§7.4) without keeping the login text; it is not a secret (an e-mail is guessable). |

Details of the envelope and the decision are in family-hub's `docs/CONTRACT.md` and `docs/SECURITY.md`.

## 4. Records

### 4.1 What a record is

| Field | Where it lives | Notes |
|---|---|---|
| `id` | vault | `rec_…` |
| `alias` | vault (encrypted at rest) | §4.3 |
| `site` | vault (encrypted at rest) **and** inside the bundle | the text as the person entered it; vault derives `origins` from it (§4.4) |
| `origins` | vault (derived) | 1–5 origins |
| `hint` | vault (encrypted at rest) | optional, at most 40 characters, typed by the person, e.g. `a•••@mail` or `work`. Shown on the screen and in the confirmation, **never** in an MCP answer |
| `bundle` | vault, opaque | the device-sealed bundle of one form submission (§3): `login`, `password` sealed, `site`, `alias` and `hint` bound in (H1). The record also stores which form (`add` or `edit`) produced it: the confirm names that form. |
| `bound` | vault (encrypted at rest) | the `alias` text the bundle carries bound in, exactly as the form sent it with the bundle: the record's **explicit alias**. A rename keeps the bundle and so this text; every confirmation of the record expects it (§7.2). Empty when the person left the alias empty (the domain is the alias) and for a record saved before aliases were bound: its confirmations expect the site only, and it is used only while it is the person's one login for its site (§4.3) |
| `device` | vault (not shown) | `confirm.BundleKID(bundle)`: the kid of the device key the bundle is sealed to (H9); only that device can approve |
| `drift` | vault (not shown) | set by a rename that keeps the bundle and changes the alias or the hint, so the text the bundle carries bound in is no longer the record's; cleared by a new bundle. A drifted record offers no bundle to the edit form (§4.2, sealed prefill). A record saved before the flag counts as drifted when its alias is not `bound` (trimmed), or, with no `bound`, not the default alias; a hint renamed before it cannot be seen and costs one refusal on the phone, mended by the next save |
| `signup` | vault (encrypted at rest) | set on a record a sign-up wrote (§7.4): `{state, at, client, receiver, name, key}`, state `pending` (approved, no report yet), `new` (the site took it) or `unclear` (the form may have been sent, the site did not show that it took it). Cleared by the first login with it that reports `done` or `needs_code`, and by a new bundle from the edit form |
| `created_at`, `updated_at`, `last_used_at` | vault | |

No one-time-code seed (TOTP) in v1. Decision: a seed in the vault would make one approval worth two factors for good,
and a compromised browser at one fill would keep the second factor forever. When a site asks for a code, `vaultd`
reports `needs_code` and the agent asks the person. A later version may add a device-side field whose re-seal output
is the current code only (the seed never leaves the phone); that is a generic C2 extension, not part of v1.

Per person, vault also keeps:

- `recent`: one record id or none (R4). It points at the record the person **added or marked "Use next" last**. It never
  expires and moves only when the person adds or marks another record, or the record is deleted (then none).
- Receivers (§8) with, per receiver, `known`: the set of record ids already approved with that receiver. It feeds
  only `vault_aliases` (§6.1); it no longer decides whether a login goes straight to the phone (§6.2, D8).

Storage: Mongo (`storage.database: mongo`), **one document per (`acc`, `person`)** holding the whole person state as
one AES-256-GCM blob under the account's data key (wrapped by `HUB_KEK`; AAD `vault/key/<acc>` and
`vault/<acc>/person/<id>`). Records (at most 500), receivers (with an open pairing's capability in clear until the
receiver fetched it, §8.3), requests and the outbox are inside the blob, so no alias, site, hint, receiver name or
request is ever plaintext in the database. Beside the blob the document has plaintext index fields that are only
random ids, hashes and times: the receiver ids, the next timeout and the unacknowledged outbox ids. Pending pairings
(§8.3) belong to no person until a person enters their code, so they are documents of their own in a second
collection, found by the code (a fingerprint of a public key); their key, suggested name, backends and mode are sealed
under a key derived from `HUB_KEK` (HMAC-SHA256 of a fixed label; AAD `vault/pairings/pairing/<code>`), and beside that
they hold only times, the binding's account, person and receiver ids, and the end (`denied`, `expired`). Every change of a person is one write with
optimistic versioning under an in-process per-person lock, so a request, the receiver it touches and the outbox item it
causes are atomic (the contract's "item in the same write") without Mongo transactions. A memory backend exists for
tests. Cost: a person with 500 records rewrites about 1.6 MB per change; a bundle is about 3 KB. Online state, long-poll
wake-ups, nonces and rate limits are in memory (the deployer runs one process). Account delete drops the account key
and every document; person delete erases the person's document; both drop the pending pairings bound to them.

### 4.2 Adding, editing, deleting (R5: phone only)

Records change only through module forms (C1) whose secret fields are sealed to the person's device (C2). The forms
are offered only to clients that can seal to a device; the web cannot add or edit (H2).

**One more way in, the mint (v1.4).** A sign-up's record is written from the bundle the phone returns with its
approval of a mint confirmation (§7.4). R5 holds in substance: the phone made that bundle after Face ID, as a
submission of the form `add` (`login` and `password` sealed, `site` and `alias` bound), and vault and the hub only
carry it. The record is indistinguishable from one the person added with the form, but for its `signup` mark.

Form `add` ("Add a login"), opened from the screen's document action "Add a login" and from the logins' first row:

| key | label (en) | type / seal | autocomplete | required |
|---|---|---|---|---|
| `site` | Website | text, bound into the bundle (H1), at most 512 bytes; help "Several addresses, separated by spaces." | `url` | yes |
| `login` | Username | sealed to the device | `username` | yes |
| `password` | Password | sealed to the device | `current-password` | yes |
| `alias` | Short name | text, bound; a confirmation expects it when it is given (§7.2) | — | no; empty means the site's domain (§4.3), and is refused `alias_needed` when another login exists for the site or the domain is taken |
| `hint` | Hint | text, bound, at most 40 characters | — | no |

Form `edit` ("Change login"), opened from a login's page ("Edit") or its row: the same fields for that record (H3: a
form opened from a row knows the row), none of them required.

**What it prefills.** The texts the record's bundle carries bound in, exactly as they were sent: `site` (the site
text, scheme and all), `alias` (`bound`; empty for a record whose alias is the default domain, the help line says
so) and `hint`. Two exceptions: a login that needs a name (§4.3) has `alias` empty, to type, and the form's notice
says why; a drifted record (`drift`, §4.1) shows its current alias.

**Sealed prefill** (hub contract "Sealed prefill", `FormState.bundle`). With those values the form state carries
`bundle: {form, value}`: the record's stored bundle and the form it was sealed for (`add` or `edit`), the same pair
every confirmation of the record names. The person's iPhone, and only the one that sealed it, checks its own signature
on it before Face ID, opens it after one Face ID, and fills `login` and `password` only when every text field of the
form equals, byte for byte, the text bound in it; otherwise it shows the fields empty with a reason. Vault offers it
only when all of these hold:
- the record does not need a name (§4.3): two bundles of one site that carry no alias are the one swap the phone's
  text check cannot tell apart, and the save the person must make there would make a swap permanent (SR1 P-L1);
- the record has not drifted: its bound text would not match, and the phone would refuse it after a wasted Face ID;
- a bundle is stored.

Offering it costs nothing new: the module sends the same bundle in every confirmation, holds no key and learns
nothing. The hub passes it to the app's session only; the web and old apps never see it and show the form as before.

**Saving** (the module promises keep-when-empty, which the app's fallback relies on):
- **With a bundle**, a new bundle replaces the old one: `site` is required (`required`), the bundle's `site`, alias
  and hint become the record's, `drift` is cleared, and the record leaves every receiver's `known`. The app seals a
  fresh bundle on every save it makes in prefilled mode, so the bound text never drifts from the record's. There is no
  way to keep a secret value without the phone's bundle: the module cannot read the old one to merge it. The alias is
  as on `add` (optional unless another login exists for the site, §4.3).
- **Without a bundle**, it is a rename: only `alias` and `hint` change and the bundle stays. `site` must be empty or
  name the stored site: equal to it once both went through the app's normalization of a `url` field (trimmed, and
  `https://` in front of a text without a scheme), so a site an older app stored without a scheme (`ipko.pl`) and the
  app sends back as `https://ipko.pl` is still a rename (SR1 X-L1); the stored text is kept as it was. Another site is
  refused on `login`, `site_needs_login` "To change the site, enter the username and password.": a site is only ever
  changed together with the login and password sealed to it. A rename that changes the alias or the hint sets `drift`.
- A login that needs a name (§4.3) is changed only by a new bundle that carries an alias: a rename alone is refused,
  `alias_needed` with no alias typed, or on `login` `name_needs_login` "To save the short name, enter the username and
  password too." with one.
- An app from before the prefill shows the site filled and the sealed fields empty; leaving them empty is a rename, as
  before.
- **A partial fill replaces the stored login whole.** A bundle always carries what the person typed in that save: if
  only the password is typed, the bundle holds a password and no username, and the stored username is gone (§9.5 then
  does a password-only fill). Keep-when-empty applies only when both sealed fields are empty (a rename). To lower the
  risk the edit form's `password` field carries a help line: "Leave the username and password empty to keep them; to
  replace them, fill in both." The newer app shows it and enforces all-or-none on an edit form with two or more
  device-sealed fields, in every mode.
- **Residual: App Store 1.0.0.** That version shows no `help` line and has no all-or-none check, so on 1.0.0 a
  password-only edit still replaces the login whole. Vault cannot tell it from a full replace: it cannot open the
  bundle.

The module cannot open a bundle, so it checks that a valid bundle is present (`confirm.ValidBundle`) and leaves it to
the app to enforce `required` on the sealed fields; a password-only bundle is therefore possible and `vaultd` handles it
(§9.5). Old apps that post `add` or `edit` as plain tab actions get `400 update_app`.

**The `site` text is clean text of at most 512 bytes** (C2's limit for an `expect` value: the phone compares the bound
text as the form sent it, byte for byte). The form refuses control and format characters and newlines (`site_invalid`);
the separators of several addresses are spaces and commas only. §4.4's 2048 bytes per part is the parser's limit and is
unreachable through the form.

Field errors (C1's field-level refusal): `alias` `alias_taken` "Another login already has this name. Choose
another.", `alias` `alias_invalid` "Use lowercase letters, digits, dots and dashes.", `site` `site_invalid` "Enter
the website's address, e.g. https://example.com.", `site` `too_many_sites` "At most five addresses.", `login` /
`password` `required` "Required.", `alias` `alias_needed` "Another login exists for this site. Give this one a short
name." (the alias is empty and another login has the site, or the site's domain is already the alias of another
login), `login` `site_needs_login` and `name_needs_login` (an edit without a bundle, above), form-level
`too_many_records` "You have 500 logins, the most a person
can keep." An `alias` with control or format characters (around the name too, e.g. a newline) is `alias_invalid`: the
text travels as an `expect` value. Editing with a new `login`/`password`/`site` removes the record from every
receiver's `known` (`vault_aliases` stops listing it for them); a rename keeps it known. In a rename, absent `alias`/`hint` keep the
old value and an empty `alias` means the default (§4.3).

**Why an alias in the bundle matters (SR1/SR2 M1, FX-M1's follow-up).** The phone's bundle signature proves that a
bundle is one the phone sealed, for this hub, module, account, person and form, but not which of the person's records
it was saved as: whoever hands vault a bundle (the hub, at the form's POST) could hand over another authentic bundle
of the same person and form. Every confirmation therefore expects the record's `site` text and, when its bundle
carries one, the `alias` text, and the phone refuses a bundle that does not carry them bound (`mismatch`). The app
binds only the text fields the person sent, so an alias that the person left empty (the owner's rule: **the site's
domain is the alias by default**) is not in the bundle, and that record expects the site only. Two logins of one site
whose bundles carry no alias cannot be told apart, and neither can a login with the site only from one with a site
and an alias: the other's bundle passes the site-only check. That is the swap gap, closed by §4.3: whenever another
login exists for a site, a login that carries no alias of its own is not used until it is saved again with one, and a
second login for a site is added only with one. An alias that a record's bundle carries stays taken (`alias_taken`)
after a rename until that bundle is replaced or deleted.

Delete: a row action "Delete" (destructive, with the question "Delete this login? Assistants can no longer use
it."). It deletes the record, removes it from every receiver's `known`, and clears `recent` if it pointed there.
Open requests for it end as `failed` (`record_gone`).

### 4.3 Alias rules

- Optional, typed by the person (§4.2). **The default is the site's domain** (the owner's rule: every login has an
  alias, by default the domain): empty, the alias is the **registrable domain** (eTLD+1, `golang.org/x/net/publicsuffix.EffectiveTLDPlusOne`) of the first origin's host,
  lower-case, punycode for IDN. For an IP address or `localhost` the host itself (`127.0.0.1`).
- Unique per person among their records' aliases **and the aliases their bundles carry** (`bound`, §4.1); otherwise
  `alias_taken` on the `alias` field for a typed alias, and `alias_needed` for the default (the person left it empty:
  the domain is taken, so the form asks for an alias of its own) (the form stays open with the other values intact where C1 allows). The alias is
  stored trimmed of spaces; `bound` keeps the text as sent.
- The syntax of §3; `recent` is refused (`alias_invalid`).
- An alias is renamed only through `edit`. Receivers know records by id, so a rename keeps them known.
- **Sign-up aliases** (v1.4, §7.4): a sign-up's alias is the one the assistant typed, else the site's domain; when it
  is taken (an alias or a bound alias of a record, or the alias of another open sign-up) the first free of
  `<base>-2` … `<base>-99`, the base cut so the result keeps the syntax and 63 characters. An open sign-up reserves its
  alias: the forms answer `alias_taken` (typed) or `alias_needed` (left empty) for it. The mint always binds the alias,
  so a sign-up's record never needs a name; an older login of the same site that carries none then does (the swap
  gap below), exactly as after a second login added with the form, but only when that login's `site` text is the
  sign-up's origin byte for byte (`https://example.com`): the minted bundle binds that text, so it can never pass the
  confirmations of a login saved as `example.com` or `https://example.com/login`. An unclear sign-up for an account
  the person already has (the commonest cause of `signup_unclear`) then leaves their working login alone. Once a
  login with the sign-up's record went through (`done`), it counts like any other login.
- **A second login for a site needs an explicit alias.** A form that would save a bundle with no alias while another
  login of the person has one of its origins (or the default alias is taken) is refused `alias_needed`.
- **A login that needs a name** (swap gap, §4.2): a record whose `bound` is empty while another record of the person
  shares one of its origins (a sign-up's record only with the same `site` text, above). This happens when the second login is added later, and for a record saved before aliases
  were bound. vault does not use it until it is saved again with an explicit alias (a new bundle: the bundle carries
  the alias, so only a re-save can fix it):
  - `vault_login` by its alias, by `recent`, or by a site that goes straight to it: refused `needs_name`, text `Give
    this login a short name: another login exists for this site. Ask the owner to edit it on the Vault screen of the
    Family Hub and save it with a short name. Until then it cannot be used.` Nothing is counted against the limits.
    (An alias the receiver does not know goes to a pick like any other and gives the assistant nothing; §6.2.)
  - The choice of it in a pick, and **Show**: refused `422 login_needs_name` with the person's sentence `This
    login cannot be used yet: another login exists for this site. Edit it and give it a short name.` A pick stays
    open.
  - A request that was already on its way when the second login was added, and reaches its confirmation: `failed`
    with `needs_name` (the same text for `vault_wait`); nothing is written.
  - `vault_reveal` answers as always (it must not tell whether a login exists, §6.5); the person gets an alert with
    the same sentence on the phone instead of the login.
  - On the screen its row has the badge `Needs a short name` (warning), the subtitle `<host> · another login exists
    for this site. Edit it to give it a short name.` and only the actions **Edit** and **Delete**; **Edit** opens
    the form with the alias empty and the notice `Another login exists for this site, so this one needs a short name.
    Fill in website, login, password and a short name.`

### 4.4 From `site` to origins (shared code, `internal/origin`)

vault and `vaultd` MUST run the same function (`origin.Parse(site string) ([]string, error)`):

1. Split the text on ASCII white space and commas; drop empty parts. 1–5 parts, each at most 2048 bytes.
2. A part without `://` gets `https://` in front.
3. Parse as a URL. Refuse user info. Scheme `https`; or `http` only when the host is `localhost`, `127.0.0.1` or
   `[::1]` (for local and test sites).
4. Host: lower-case; IDN to punycode (`golang.org/x/net/idna`, Lookup profile); refuse an empty host.
5. Origin = `scheme://host` plus `:port` when the port is not the scheme's default. Path, query and fragment are
   ignored.
6. Deduplicate, keep the order.

**Matching** is exact: a page matches a record when the origin of the document that holds the login fields, and the
origin of the top-level page, are both in the record's origins. No subdomain or registrable-domain wildcard: a
person who logs in at `https://login.example.com` from `https://www.example.com` enters both.

**Page check** (`origin.Of`, `origin.Allowed`, used by `vaultd` on a tab's URL): the origin of an `http` or `https` URL
without user info, built as above but for any host; `Allowed` is true only when it is exactly one of the record's
origins. Everything else (`about:blank`, user info, a different port or scheme) is not allowed.

Lookup by site (for `vault_login(site)`): the assistant's URL is put through steps 2–5 (one part). A record **matches
exactly** when that origin is in its origins, and **matches loosely** when the registrable domain of that origin equals
the registrable domain of one of its origins. Loose matches only order the candidates the phone offers (§7.3).

## 5. The vault screen

The module's tab document (hub contract "Tabs": document actions, form actions, row pages, and the optional `lead`,
`preview`, `tap` and `TabActionResult.confirm`). `refresh_after` is 15 while a pick or a re-pair is open, 60 while the
newest request is less than an hour old (its relative time moves), else 300. Texts below are the English ones; every
text exists in the 14 languages of the hub. Times are relative ("in 4 min", "5 min ago"), and a computer's connection
day is the UTC day: the module does not know the person's time zone. The document is checked against
`contract.ParseTabDocument` and `CheckTabForms` in tests, also with 500 records (the screen then shows the first rows
that fit, with the footer "Showing N of M logins."). One verb names the link between the vault and a computer:
**Connect** and **Disconnect** (never pair, unpair or revoke on a screen).

Document actions: **Add a login** (id `add`, icon `plus`, opens form `add`) and, while the person has a login,
**Move to 1Password…** (id `export`, icon `share`, `export: login`, v1.4, below). The form `pair` opens from the row
`pair` of the connections, and still from the document (empty section and row) for an app that shows a document of
v1.1. Either form posted as a plain tab action (an app older than forms) is refused `update_app`.

**What waits for the person never pushes the list down.** An open pick (§7.3) is the document's `attention` card: title
`<asker> asks to log in to <host>` (the asker is "Claude", "ChatGPT", or the receiver's name for the agent), subtitle
`Your assistant's request · code <code> · expires in 4 min`, tone warning, and the action **Choose a login** (id
`pick:<request id>`, icon `checkmark`, form `pick`). With more than one open pick the card is the first asked. Every
open pick is also a row of the activity with that action as its `tap`, for the others and for an app without the card.
The form `pick` has the one field `login`, a `choice` whose options vault sends per opening: the candidates (`<alias> ·
<place> · <hint>`, or `<alias> · Needs a short name`, whose choice is refused, §4.3), then `none` "None of these",
which declines. A pending re-pair is on its connection's row, below.

Sections, in order, each only when it has a row:

1. **Connections** (id `receivers`): one row per receiver that is not revoked and not waiting for its pairing's
   approval (§8.3), row id = receiver id, `page: true`, no actions (they are on its page): lead `laptop` (`server` for
   memory and sealed mode, §8.10), title the name, badge `online` (success), `offline` (neutral) or `needs approval`
   (warning: a generation a re-pair made, §8.7, before the phone has pinned it), and, when not online, the subtitle
   `last seen 2 h ago` or `not connected yet`. After a module restart one that was online and has not polled yet keeps
   `online` with `last seen 1 min ago` for up to 40 s (§8.5). While a re-pair waits (§8.7): the lead in tone warning,
   the badge `needs approval` and the subtitle `Approve on your iPhone · code <code>` (no action: the confirm item
   carries the decision, and the key). No key fingerprint. Revoked by the tripwire: badge `disconnected`
   (danger) for 7 days, subtitle `Two copies used it. Connect it again if this was you.` The section always ends with
   the row `pair`: lead `link` in tone accent, title `New connection`, subtitle `Assistants log in to sites through
   it` only while no computer is connected, `tap` `pair` and the action `pair` (icon `link`, form `pair`).
   The screen names a receiver by the name it paired with, except a sealed receiver of the browser backend (one per
   person, paired with a slug such as `browser`): on the tab, its page and their questions it reads `Browser
   (<person>)` in the person's language, the person being the identity's display name (`Browser` without one).
   Mode and backends are the receiver's own claim at `pair_start`, so its name follows (`Browser (<person>) ·
   browser-2`) when it is not `browser` or when the person has more than one such receiver not revoked; the same
   label names it in the activity and in a login confirmation's `Through:` line.
2. **Logins** (id `logins`, `preview` 4): one row per record, the last used first, then the ones never used, the last
   added first. Lead a monogram: the alias's first letter, upper-cased, keyed on the registrable domain of the first
   origin (two logins of one site share its colour). Title the alias; subtitle `place · hint`, where place is the first
   origin's host without `www.` and with ` +N` for more origins, left out when it equals the alias. Badge `Needs a
   short name` (warning); else, for a sign-up's login (v1.4), `new` (success) for 24 hours after the approval once the
   site took it, `unconfirmed` (warning) while it is `pending` or `unclear`. `page: true`. Actions (swipe and menu, a row has at most 4): **Use next** (id `use_next`,
   icon `pin`, marks `recent`; not on the login that is `recent`), **Show on iPhone** (id `show`, icon `faceid`, §6.5),
   **Edit** (id `edit`, icon `pencil`, form `edit`), **Delete** (id `delete`, icon `trash`); a login that needs a name
   has **Edit** and **Delete** only. Without records, the one row `first`: lead `plus` in tone accent, `Add your first
   login`, subtitle `Stored only on this iPhone`, `tap` `add` and the action `add` (form `add`).
3. **Activity** (id `requests`, `preview` 3, footer `Last 24 hours.`): the requests of the last 24 hours, newest first,
   at most 20 rows, metadata only. Consecutive requests of one record (or asked alias or site), receiver, client and
   status, each within 60 minutes of the one after it, are one row with a count (`logged in (4)`) and the id of the
   oldest, so the row stays the same while newer ones join; an open pick never joins one. Title the record's
   alias, or what was asked (the alias or the site's host); `detail` how long ago; subtitle the lower-case status word,
   the asker, and the receiver's name only while two or more receivers are connected. Lead the status symbol: `done`
   (success) for logged in; `waiting` (accent) for waiting and logging in; `attention` (warning) for code needed, site
   awaits confirmation, wrong site, no login form, tab closed, didn't answer, no iPhone to approve; `failed`
   (danger) for password refused, login refused, form refused input, failed; `skipped` (neutral) for you declined and
   timed out. A failure code is never shown. No action. A sign-up (v1.4) is titled with its login's alias once the
   phone made it, else the site's host; its words: `signed up` (`done`, success), `sign-up not confirmed`
   (`attention`, warning: `signup_unclear`, and a failure that kept the login), `no sign-up form`, `other login in the
   form`, `password rules not met` (`attention`, warning), the others as for a login. A login and a sign-up never
   merge into one row.

`empty`: title "No logins yet", text "Add one from your iPhone with Add. Assistants can then log in to that site
after you approve on your phone." (the connections' call to action means a document always has a row, so the hub
shows it only in its own error cases).

**Pages** (`GET /hub/v1/tab/page`). A login (`logins`, record id): lead its monogram, title the alias, subtitle the
first origin's full host, `edit` **Edit** (form `edit`); actions **Show on iPhone** (first, so drawn tinted), **Use
next** (unless it is `recent`), and the destructive **Delete login** with its question; facts `Last login` (`16 min
ago · Claude` from the newest done request, the time of `used` once the request is gone, else `not used yet`),
`Assistants use it next: Yes` on `recent`, `Sites` with two or more origins, `Hint` when set. A login that needs a name
has a text block that says why and what to do, and no Show or Use next. Since v1.4 every login page has the action
**Move to 1Password** (id `export`, icon `share`, `export: login`) after Use next and before Delete login; a
sign-up's login has its badge, the fact `Created` (`Claude through mac · Dec 25`: the asker, the receiver's current
label, else the one it had, and the UTC day of the approval), and, while `unclear`, the text block `Vault could not
tell whether <host> created the account: the sign-up form was still on the page after sending. Log in to check; if
the account does not exist, delete this login.` A connected computer (`receivers`, receiver
id): lead `laptop` or `server`, title the name, its badge and subtitle as on the row; facts `Connected` (the day),
`Works through` (the backends, e.g. `Paseo`, when known), `Last login` (`16 min ago · <alias>`, from the newest done
request through it); actions **Forget login choices** (`forget`, icon `reset`, clears `known`, the list `vault_aliases`
gives for it, with a question) and the destructive **Disconnect** (`revoke`, icon `disconnect`, question "Disconnect
<name>? Assistants can't log in through it until you connect it again."). Any other section or row, or one that is
gone, answers `404 gone`. A page's actions post as the row's actions.

**Exports** (v1.4, hub contract "Tabs": the action kind `export`, the manifest's `exports`, §11). The iPhone app runs
an `export` action itself: it asks the hub for the list (`POST /hub/v1/tab/export` without `ids`) or the bundles (with
`ids`), and hands the logins it opens after one Face ID to the system's Credential Exchange, which the person sends
to 1Password (or another app). vault authorizes the call as the action it names: the document's **Move to
1Password…** while the person has a login, or a login page's **Move to 1Password** for an existing login, which
exports that login only; anything else, and an export other than `login`, is `404 gone`. The list is every login, in
the screen's order, `{id, title: alias, subtitle: host}` (at most 500). The bundles are the records the `ids` name
(unknown ids left out; a page's action its own login only): `{id, title: alias, note: "From Family Hub Vault",
bundle: {form, value}, expect}`, `expect` as the record's confirmations (§7.2). The hub hands bundles to the app's
session only and checks each against the export's forms and the person's devices; vault never learns what was moved.
An export action posted as a plain tab action (an older app, the web) is refused `400 update_app` with `Moving logins
to 1Password works in the Family Hub app on an iPhone with iOS 26. Update the app there.`

**Confirmations opened in place.** **Show on iPhone** answers the id of the show confirmation it wrote, a pick the id
of the login confirmation it leads to (`vault:<request id>`, written once the receiver's key is in), and the form
`pair` the id of the trust confirmation (`vault:pair:<receiver id>`), in `confirm`; the hub passes it to the app only
once it holds that confirmation. The toast stays for apps that predate it.

Every action is re-authorized by vault against (`acc`, `sub`) and the current state, as the hub contract requires. An
unknown or stale row or action answers `404 gone`; a request that is no longer picking, `gone` too.

## 6. MCP tools

Five tools, all person-scoped (`acc`, `sub` of the identity). Results are MCP tool results with a `text` content
(the sentence the assistant reads) and `structuredContent` (the data). Errors are `isError: true` with the text of
§6.6 and `structuredContent` `{"error": "<code>", "message": "<text>"}`. Every input is optional in the JSON schema;
the module checks the shape itself and answers the fixed `invalid` sentence, so a client's own schema validation never
produces a different message. Every tool description carries the rule below. **No answer, error, timing or status ever depends on whether an alias or a site exists among the person's records,
except `needs_name` for a login that cannot be used until it has a short name (§6.2), `too_many_records` (a count,
§6.7), and the time to `expired` of a login nobody answers (§7.3, THREATS 4.15).**

| Tool | access | Purpose |
|---|---|---|
| `vault_aliases` | read | the receivers, or the aliases a receiver may use |
| `vault_login` | write | ask to log in on a receiver's tab |
| `vault_signup` | write | create the login of a new account on a receiver's tab (v1.4, §6.7) |
| `vault_wait` | read | wait for a login or sign-up request's outcome |
| `vault_reveal` | write | show a login on the person's phone only |

(The plan calls the last one `reveal`; tool names share the `vault_` prefix.)

Tool descriptions (manifest and `tools/list`) MUST say: never ask the person to type a password into the chat; never
read, print or copy values of password fields; log out of the site when done.

### 6.1 `vault_aliases`

Input: `{"receiver"?: string}` (receiver-name syntax).

- Without `receiver`: `{"receivers":[{"name":"mac","online":true}]}`, text `Receivers: mac (online), server (offline).
  Call vault_aliases with a receiver to see the logins it can use.` No receivers: text `No receiver is paired. The
  owner pairs one with the Family Hub app on the iPhone: a Mac from the Vault plugin of Paseo (or vaultd pair), the
  browser module from its Browser tab in the Family Hub app (Connect to Vault).`
- With `receiver`: `{"receiver":"mac","online":true,"aliases":["bank.example","mail.example"],"recent":true}`.
  `aliases` are the receiver's `known` records' aliases, sorted. `recent` is `true` when the person has a `recent`
  record (whether or not it is known to the receiver; the alias is not given). Text: `mac can use: bank.example,
  mail.example. "recent" is the login the owner marked last. Other logins: call vault_login with the site's address;
  the owner picks the login on the phone when it is not clear which one.`
  `known` feeds only this list. It tells the assistant nothing about how a login will go: a login by an alias or a site
  that matches exactly one record goes straight to the phone whether or not it is listed (§6.2).

### 6.2 `vault_login`

Input:

```json
{"alias": "bank.example", "receiver": "mac", "target": "paseo:ag_123/tab_456"}
{"site": "https://bank.example/login", "receiver": "mac", "target": "paseo:ag_123/tab_456"}
```

Exactly one of `alias` (alias syntax, or `recent`) and `site` (at most 2048 bytes). `receiver` names a receiver of the
person; `target` has the target syntax (§3). For a Paseo tab the agent calls the Paseo tool `vault_target(browserId)`
(§10) and passes the `target` it returns; the tool description says so. `vaultd` fills a Paseo target only when the
agent it names made it with `vault_target` in the last 30 minutes (§9.6, SR2 L6): a hand-built string ends as
`target_gone` (detail `unbound`). For the browser module (§8.10) the assistant calls the module's `browser_login` on
the open login page, which answers the `site`, `receiver` and `target` (`browser:<session>/<tab>`) to pass; the module
fills only a target its `browser_login` made in the last 30 minutes. The tool description names both.

Order of checks (each failure is an error of §6.6, and none but the last looks at records): shape → receiver exists
and is not revoked (`receiver_unknown`) → the receiver is online (`receiver_offline`, §8.5) → the target's backend
prefix is one the receiver declared at pairing (`target_invalid`) → limits (`busy`, `rate_limited`) → the login the
request would go straight to (below) needs a name (`needs_name`, §4.3) → create the request. The last check tells an
assistant that a login which needs a name exists for the alias, `recent` or the site it named (THREATS 4.15).

Answer (identical for an alias that exists, one that does not, `recent`, any site; but for a login that needs a name):

```json
{"request_id": "lr_x9…", "code": "4821", "status": "waiting"}
```

Text: `Tell the owner the code 4821 and ask them to approve on their phone. Then call vault_wait with request_id
lr_x9….`

The request then follows §7: **direct** when exactly one record matches (D8): the alias, or `recent`, names a record,
or exactly one record of the person matches the site exactly (§4.4). It does not matter whether this receiver used the
record before: the confirmation shows the site, the alias and the receiver, and the person approves with Face ID. With
no match, or several records on the site, it is a **pick** (the person chooses on
the phone).

### 6.3 `vault_wait`

Input: `{"request_id": string, "wait"?: integer 0–55, default 50}`. Holds the call until the request's status
changes from the one the caller last saw or `wait` seconds pass, then answers the current status. It sleeps until the
person's state changes or the request's own deadline passes (no reload on a clock); at most 4 calls of one person are
held at once, a fifth gets `rate_limited` (L4).

```json
{"request_id": "lr_x9…", "status": "done", "alias": "bank.example", "tab": "bid_42", "message": "Logged in, in …"}
```

`alias` only with `done` (the record is known to the receiver from then on); for a sign-up, §6.7. `tab` only with `done`, `needs_code`,
`login_sent` or `captcha`, when the receiver's report carried one (§9.7, D4): the receiver's own tab, where the site's session now continues,
which it handed to the agent. `message` = the text content:

| `status` | Text |
|---|---|
| `waiting` | `Waiting for the owner to approve on the phone (code 4821). Call vault_wait again.` |
| `done` | with `tab`: `The password was sent and the site no longer asks for it, in a new tab of yours: <tab>. Your login tab was closed; continue in the new one. Check the page: some sites (banks) still wait for a confirmation in their app. Log out of the site when you are done.` Without (no tab was handed over: a receiver that fills in the tab the target names, as the browser module does, §8.10, or a `vaultd` that could not hand its own tab over, §9.6 step 9; the sentence names no tab of the receiver's, so it fits every receiver): `Logged in: the receiver filled and sent the form in the browser. Check the page. Log out of the site when you are done.` (until this version: `…in a tab of its own and reloaded your tab…`) |
| `needs_code` | with `tab`: `The site asks for a one-time code, in your tab <tab> (your login tab was closed). Ask the owner for the code and type it there. Log out of the site when you are done.` Without (the receiver could not empty the fields, so it closed its tab, §9.6 step 9): `The form was sent and the site now asks for a one-time code, but the receiver could not hand you that page safely and closed it. Open the site in your tab again and see whether you are logged in; if not, ask the owner whether to try vault_login again. Log out of the site when you are done.` Without, on a `browser:` target (the browser module filled in the agent's own tab, which stays open, §8.10): `The form was sent and the site now asks for a one-time code. The page stays open in the owner's browser session: continue in that tab. Ask the owner for the code and type it there, or call browser_handoff so the owner types it themselves. Do not open the site again. Log out of the site when you are done.` |
| `login_sent` | with `tab`: `The login was sent and the site moved on without asking for a password, in your tab <tab> (your login tab was closed). It may wait for an e-mail link or a confirmation in an app: check the tab and ask the owner. Log out of the site when you are done.` Without (the receiver could not hand the page over safely): `The login was sent and the site moved on without asking for a password, but the receiver could not hand you that page safely and closed it. Open the site in your tab again: it may wait for an e-mail link or a confirmation in an app. Ask the owner. Log out of the site when you are done.` Without, on a `browser:` target: `The login was sent and the site moved on without asking for a password. The page stays open in the owner's browser session: continue in that tab. It may wait for an e-mail link or a confirmation in an app: check the page and ask the owner, or call browser_handoff so the owner finishes it themselves. Do not open the site again. Log out of the site when you are done.` |
| `rejected` | `The password was sent, but the site still asks for it. Nothing more was tried, so retries cannot lock the account. Tell the owner.` |
| `login_rejected` | `The login was sent, but the site did not go on to the password step. The password was not sent. Nothing more was tried. Tell the owner.` |
| `not_accepted` | `The site's form did not take the login, so nothing was sent. Nothing more was tried. Tell the owner.` |
| `login_rejected` with the receiver's detail `login_step`, `not_accepted` with `no_effect` (v1.4, SR-D I1) | `The site showed its login step again, empty, and the receiver saw no sign that it took the password. Nothing more was tried, so retries cannot lock the account. Tell the owner.`; `The receiver filled the form and sent it, but the page did not answer: no new page, no request the receiver could see, no message, so the site may not have received the login. Nothing more was tried. Tell the owner.` |
| `captcha` with the receiver's detail `password_form` (v1.4, EF7; SR-D L1) | without `tab`: `The receiver sent the form, and the site answered with a 'verify you are human' check beside its login form: it may not have taken the password. The receiver could not hand you that page safely and closed it. Nothing more was tried. Tell the owner, who should first check that the stored password is right; do not call vault_login again before the owner has checked it.`; with `tab`: `The receiver sent the form, and the site answered with a 'verify you are human' check beside its login form, in your tab <tab> (your login tab was closed): it may not have taken the password, and the form was emptied. Nothing more was tried. Ask the owner to solve the check in that tab and first to check that the stored password is right; do not call vault_login again before the owner has checked it.`; on a `browser:` target the same with `call browser_handoff so the owner solves it there` |
| `captcha` | v1.4: a step went out and the site shows a challenge that waits for a person (§9.7). With `tab`: `The site shows a 'verify you are human' check and waits for a person, in your tab <tab> (your login tab was closed). Nothing more was tried. Ask the owner to solve the check in that tab. Do not log in again. Log out of the site when you are done.` Without (the receiver could not hand the page over safely): `The site showed a 'verify you are human' check that waits for a person, but the receiver could not hand you that page safely and closed it. Nothing more was tried. Ask the owner to open the site in your tab and finish the login there. Do not log in again. Log out of the site when you are done.` Without, on a `browser:` target: `The site shows a 'verify you are human' check and waits for a person. Nothing more was tried. The page stays open in the owner's browser session: call browser_handoff so the owner solves it there. Do not log in again. Log out of the site when you are done.` |
| `denied` | `The owner declined. Do not ask again unless the owner tells you to.` |
| `expired` | `Nobody approved in time. Ask the owner whether to try again.` |
| `wrong_site` | `The tab was not on the login's website, so nothing was filled. Open the site's login page in that tab and try again.` |
| `no_login_form` | `No login form was found, so nothing was filled. Open the site's login page itself (not a pop-up) in that tab and try again.` |
| `target_gone` | `The tab is gone, or its target was not made in the last 30 minutes (for Paseo with vault_target, for the browser module with browser_login), so nothing was filled. Get the target again the same way and call vault_login with it.` |
| `receiver_offline` | `The receiver did not answer, so nothing was filled. Ask the owner to check that it is running.` On a `browser:` target (the browser module publishes a key only for a target of a browser session that runs, §8.10): `The browser's receiver stopped answering, so nothing was filled. Check browser_status: if the browser session ended, start it again (browser_start) and repeat the login (browser_login, then vault_login).` |
| `no_device` | `No phone of the owner can approve logins. The owner needs the current Family Hub app on an iPhone with approvals on.` |
| `failed` | `The login could not be completed (<code>). Nothing more was tried. Tell the owner.` |

`<code>` in `failed` is one of the fixed codes of §9.7 (`backend_unavailable`, `timeout`, `envelope_invalid`,
`record_gone`, `receiver_revoked`, `no_report`, `needs_name`, `internal`), or one of the phone's failure reasons (`mismatch`,
`receiver_changed`, `receiver_key`, `open`, `too_large`, see §7.2 step 4). `failed` with code
`too_many_confirmations` (the person's confirmation budget, §6.4) has its own text: `The owner's phone already got the
most approval requests the Family Hub sends in 10 minutes. Nothing was sent to the phone. Wait a few minutes and try
again.` A `request_id` that is unknown, malformed, of another
person, or older than 24 h: error `request_unknown`. Terminal statuses are kept 24 h.

### 6.4 Limits

Per person: at most 3 open requests; at most 20 `vault_login` and `vault_signup` calls together in 10 minutes; one
open request per target. Per receiver: at most 2 open requests. A pick or confirm in flight counts as open. Logins and
sign-ups share every counter, the confirmation budget included.

**Confirmation budget.** The hub takes at most 6 confirmations per person and module in 10 minutes
(`contract.ConfirmMaxPer10Min`, family-hub FX-H) and refuses the next `rate_limited`. vault writes at most that many
for a person (logins, reveals and re-pairs together) and counts each for 11 minutes, a minute more than the hub, for
the time it waits in the outbox and for the two clocks. With the budget spent:

- `vault_login` answers `rate_limited` with the wait: `The owner's phone already got the most approval requests the
  Family Hub sends in 10 minutes. Try again in <n> min.`;
- a request whose confirmation comes due (direct, or after a pick) ends `failed`/`too_many_confirmations` and nothing
  is written;
- `vault_reveal` sends nothing (the same answer as always), and the screen's **Show** is refused `rate_limited`;
- a re-pair call gets `429` with `Retry-After` until the budget has room (§8.7); `vaultd` waits that long.

The hub may still refuse (it counts at the moment it takes an item, and vault's budget is lost with its state): a
login's confirmation refused `rate_limited` ends `failed`/`too_many_confirmations` as well. The hub's other limit, 5
confirmations open at once per person and module, is reached only by 3 open logins with 2 reveals and a re-pair inside
the same 2 minutes; it ends the same way.

### 6.5 `vault_reveal`

Input: `{"alias": string}`. Always the same answer, also for an alias that does not exist:
`{"status":"sent"}`, text `If a login named “bank.example” exists, the owner's phone asks to show it there. You will
not see it.`

When the record exists: vault writes a `confirm` with the **show** request (H8) for the record's bundle: the phone,
after Face ID, shows the opened `login` and `password` for 30 seconds and returns nothing to anyone. When it does not:
an ordinary alert to the person, `No login named “bank.example” to show.` When it needs a name (§4.3): no confirmation,
an alert to the person with the sentence of §4.3, and the same answer to the assistant. Rate: 5 per person in 10 minutes, and the
confirmation budget (§6.4) (then the same answer, nothing sent). The screen's row action **Show** does the same for
that row (refused `rate_limited` past either limit, and `login_needs_name` for a login that needs a name, §4.3).
Besides these confirmations, the phone opens a bundle in one more place: the edit form's sealed prefill (§4.2), on
that phone, after one Face ID, into the form's own fields, and only beside the exact text it was sealed with.

### 6.6 Errors

| Code | Text |
|---|---|
| `invalid` | `The arguments are not valid: <what>.` (only shape: e.g. `give exactly one of alias and site`) |
| `receiver_unknown` | `No receiver named “<receiver>”. Call vault_aliases to see the receivers.` |
| `receiver_offline` | `Receiver “<receiver>” is offline. Ask the owner to start it, then try again.` On a `browser:` target of a receiver that declared the backend `browser` (the browser module, which is offline while it restarts, or, before it kept its receivers online, while no browser session ran, §8.10): `Receiver “<receiver>” is starting, or its browser session is not running. Start the browser session (browser_start) or try again in a few seconds.` |
| `target_invalid` | `That target is not one receiver “<receiver>” can use. For Paseo, get the target from the Paseo tool vault_target; for the browser module, pass the receiver and the target that browser_login returns.` |
| `busy` | `Another login is already waiting on this tab or receiver. Wait for it with vault_wait first.` |
| `rate_limited` | `Too many login requests. Wait a few minutes and try again.` (`vault_login`); `The owner's phone already got the most approval requests the Family Hub sends in 10 minutes. Try again in <n> min.` (`vault_login`, the confirmation budget, §6.4); `Too many vault_wait calls at once. Wait for the ones already running.` (`vault_wait`, §6.3) |
| `request_unknown` | `No such login request.` |
| `too_many_records` | `The owner's Vault already holds 500 logins, the most it keeps. Ask the owner to delete one first.` (`vault_signup`, when the records and the person's open sign-ups are 500) |
| `needs_name` | `Give this login a short name: another login exists for this site. Ask the owner to edit it on the Vault screen of the Family Hub and save it with a short name. Until then it cannot be used.` (`vault_login` by an alias or a site that goes straight to a login that needs a name, §4.3) |

### 6.7 `vault_signup` (v1.4)

Input (every property optional in the schema; vault checks the shape itself and answers `invalid`):

```json
{"site": "https://example.com/register", "login": "alice@example.com", "receiver": "macbook-pro",
 "target": "paseo:ag_1/tab_2", "alias": "example.com", "rules": {"length": 20, "symbols": "basic"}}
```

| Field | Rule (`invalid`: `The arguments are not valid: <what>.`) |
|---|---|
| `site` | required; at most 2048 bytes; one origin (`origin.One`: https, or http on a loopback host). The sign-up page's address; the request keeps its origin |
| `login` | required; 1–256 bytes of clean text (no control, format or line-separator character), not blank: the e-mail or username of the new account |
| `receiver` | required; the receiver-name syntax |
| `target` | required; the target syntax (§3), from `vault_target` (Paseo) or `browser_login` (the browser module), as for `vault_login` |
| `alias` | optional; the alias syntax, not `recent`; default the site's domain (§4.3) |
| `rules.length` | optional; 8–64, default 20 |
| `rules.symbols` | optional; `none` (letters and digits), `basic` (with dashes, `abcdef-GHijkl-mn0pqr`, default) or `extended` (`!#$%&*+-=?@^_`) |

The description tells the assistant to open the site's sign-up page in its tab and fill every other field itself
(name, the login it passes, terms, consents, a captcha it can solve; `browser_handoff` for one it cannot), to call
`vault_signup` on the page that asks for the new password, never to type, invent or paste a password there and not
to press the sign-up button (the receiver sends the form), and to use `vault_login` for an account that exists.

Order of checks, each an error of §6.6, none looking at a record: shape → `receiver_unknown` → `receiver_offline`
(with the browser variant) → `target_invalid` → `busy` → `rate_limited` (calls) → `rate_limited` (the confirmation
budget, with the minutes) → `too_many_records` (the records and the person's open sign-ups are 500: it tells a count,
never whether a site or an alias exists) → the request (§7.4). The answer is `vault_login`'s: `{"request_id", "code",
"status": "waiting"}` and the same sentence.

`vault_wait` answers a sign-up with `{request_id, status, message}` and `alias` with `signed_up`, `signup_unclear`
and a `failed` that kept the login (the alias is told only once the person approved). A `browser:` target uses the
browser variant where one is given:

| `status` | Text |
|---|---|
| `waiting`, `denied`, `expired` | as for a login (§6.3) |
| `signed_up` | `Registered: the receiver filled the new password and sent the form. Saved in the owner's vault as <alias>. Check the page: the site may send a confirmation e-mail.` |
| `signup_unclear` | `The receiver filled the new password and sent the form, but the sign-up form is still on the page: the site may show an error (the e-mail is taken, a field is missing, a captcha). The password fields were emptied. Check the page and tell the owner. The login is saved in the owner's vault as <alias>, marked unconfirmed. If the account was not created, fix the form and call vault_signup again with the same site and login; never type a password yourself.` |
| `signup_unclear` with the receiver's detail `form_reset` (v1.4, EF6) | `The receiver filled the new password and sent the form, and the site showed the sign-up form again with every field empty and no message: it may have created the account. The login is saved in the owner's vault as <alias>, marked unconfirmed. Look for a confirmation e-mail, or try vault_login with it; only if the account was not created, call vault_signup again with the same site and login. Never type a password yourself.` |
| `signup_unclear` with the receiver's detail `no_effect` (v1.4, EF6) | `The receiver filled the new password and sent the form, but the page did not answer: no new page, no request the receiver could see, no message, so the site may not have received it. The password fields were emptied. The login is saved in the owner's vault as <alias>, marked unconfirmed. Check the page (a field the site still wants, another button) and tell the owner; to try again, call vault_signup with the same site and login. Never type a password yourself.` |
| `signup_unclear` with the receiver's detail `error_status` (v1.4, EF8; SR-D I3) | `The receiver filled the new password and sent the form, and the site answered with an error page (a rate limit, a block or a server error): it may or may not have taken the sign-up. The login is saved in the owner's vault as <alias>, marked unconfirmed. Look for a confirmation e-mail, or try vault_login with it, and tell the owner. Never type a password yourself.` |
| `signup_unclear` with the receiver's detail `raw_answer` (v1.4, EF7; the agent's tab is closed, SR-D I3) | `The receiver filled the new password and sent the form, and the site answered with a bare document (JSON or text, no page, no form), not a page that says the account was made. Your tab was closed, as such a document may show what was sent. The login is saved in the owner's vault as <alias>, marked unconfirmed. The site may have refused the sign-up (a block, a bot check): tell the owner. Never type a password yourself.` |
| `wrong_site` | `The tab was not on that site, so nothing was filled and no login was saved. Open the site's sign-up page in that tab and try again.` |
| `no_signup_form` | `No sign-up form asking for a new password was found in the tab, so nothing was filled and no login was saved. Go to the step of the sign-up that asks for the new password, then try again. For an account that exists already use vault_login.` |
| `login_mismatch` | `The sign-up form holds another e-mail or username than the login you gave, so nothing was filled and no login was saved. Clear that field and type the login you meant, then try again; never take a login from the page.` |
| `password_rules` | `The site's password rules cannot be met by the password the iPhone makes (its length or its characters), so nothing was filled and no login was saved. Tell the owner.` |
| `target_gone` | `The tab is gone, or its target was not made in the last 30 minutes (for Paseo with vault_target, for the browser module with browser_login), so nothing was filled and no login was saved. Get the target again the same way and call vault_signup with it.` |
| `not_accepted` | `The sign-up form did not take the values, so nothing was sent and no login was saved. Nothing more was tried. Tell the owner.` |
| `receiver_offline` | `The receiver did not answer, so nothing was filled and no login was saved. Ask the owner to check that it is running.` Browser: `The browser's receiver stopped answering, so nothing was filled. Check browser_status: if the browser session ended, start it again (browser_start) and repeat the sign-up (browser_login, then vault_signup).` |
| `no_device` | `No phone of the owner can create logins. The owner needs the current Family Hub app on an iPhone with approvals on.` |
| `failed`, nothing kept | `The sign-up could not be completed (<code>). Nothing more was tried and no login was saved. Tell the owner.`; `receiver_outdated`: `The receiver is too old for sign-ups, so nothing was filled. Ask the owner to update it (the Vault plugin of Paseo, or the browser module).`; `device_changed`: `The owner approved on another iPhone than the one this receiver was paired with, so nothing was filled and no login was saved. Ask the owner to approve on the iPhone the receiver was paired with, then call vault_signup again.` (§7.4); `too_many_confirmations`: the login's text (§6.3) |
| `failed`, login kept | `The sign-up could not be completed (<code>). The form may have been sent: the login is saved in the owner's vault as <alias>, marked unconfirmed. Check the page and tell the owner.` |

## 7. Login requests

### 7.1 States

```
created ──▶ probing ──(a key arrives: discard it)──┬── direct (exactly one record matches) ─▶ keying
                                                    └── pick (none or several) ──▶ picking ──(person taps Use)──▶ keying
keying ──(key arrives)──▶ confirming ──(approved)──▶ approved ──(vaultd takes the envelope)──▶ filling
filling ──(report)──▶ done | needs_code | login_sent | rejected | login_rejected | not_accepted | captcha | wrong_site | no_login_form | target_gone | failed
any open state ──▶ denied | expired | receiver_offline | no_device | failed
```

`probing` is a liveness round trip that every request makes, so that an offline receiver shows the same way for an
alias that exists and for one that does not: vault sends `key_needed`, and when the key arrives it sends
`cancel` for it (the receiver destroys it) and goes on. In the direct path vault then asks for a fresh key
(`keying`). Every `key_needed` carries a `round` (1 for the probe, 2 for the real key, in both paths); the
receiver answers each round once with a new key and echoes `round` in `key` (§8.6, §8.9).

| State | Ends after | Then |
|---|---|---|
| `probing` | 10 s without a valid key | `receiver_offline` |
| `picking` | 5 min | `expired` |
| `keying` | 10 s without a valid key | `receiver_offline` |
| `confirming` | the confirm's `expires_at`: 2 min | `expired` (or the hub's result) |
| `approved` | 60 s without the envelope being taken | `receiver_offline` |
| `filling` | 75 s without a report (`vaultd`'s 45 s fill, its 5 s finish and a 15 s report attempt) | `failed` (`no_report`) |

`vault_wait` shows every open state as `waiting`: the moment a fill starts never shows to an assistant (SR2 C1; earlier
versions showed `approved` and `filling` as `filling`). The person's screen still shows `filling`.
A request ends at its own deadline (not at the next sweep) and is kept 24 h after that.

### 7.2 Direct

1. vault sets `keying` and wakes the receiver's long poll with `key_needed` (§8.5).
2. The receiver publishes a short-lived key for this request (§8.6). vault checks the key statement's signature with
   the receiver's identity key, the nonce (= request id), `not_after` (now + 3 to 5 min), and the tripwire (§8.9).
3. vault writes a `confirm` outbox item (C2) **in the same write** as the state change to `confirming`, and checks it
   with `confirm.CheckItem` before it is written; with the person's confirmation budget spent (§6.4) it writes nothing
   and the request ends `failed`/`too_many_confirmations`:
   - `id` `vault:<request id>`; `kind` `confirm`; `requires` `device`; `created_at` now (vault's clock: the hub refuses
     an item more than 60 s ahead of its own, `invalid`, so the module's host keeps NTP time); `expires_at` now +
     2 min; `code` the request's code (4 digits);
   - `title` `Log in to <alias>?`; `lines` `Site: <first origin>`, `Through: <name>` (`Through: Browser` for the
     browser module's receiver), `Agent: <label>` (when the round-2 key carried a `label`, §8.6), `Login: <hint>` (when set),
     `Asked by: Claude|ChatGPT|an app|an assistant` (from the identity's client);
   - `bundle`: `form` the form that produced the record's bundle (`add` or `edit`); `value` the record's bundle, byte
     for byte as the form brought it (vault never opens or re-encodes a bundle, so whatever the phone put in it, its
     FX-M1 signature included, reaches the phone unchanged);
     `expect` `{"site": "<the site text exactly as the form sent it>", "alias": "<the record's bound alias>"}`, the alias
     only when the record's bundle carries one (§4.1) (H4:
     the phone compares the bound text byte for byte, and fails `mismatch` on a bundle of another record, §4.2; the
     sheet shows both under "Checked"; `alias` is the text the bundle carries, which a rename does not change, so
     after a rename the title's alias and the checked one differ until the record is saved with a new bundle (a
     save from the prefilled edit form always is, §4.2); a
     record without an explicit alias has the site only, and is never confirmed while another login exists for its
     site, §4.3); `receiver` `{id, name, identity, key, key_exp, key_nonce, key_sig}` (the §3 key statement, with
     `key_nonce` = the request id); `context` (below).
4. The hub's result (`POST /hub/v1/notify/result`) for `vault:<request id>`:
   - `approved` + envelope: vault checks the answer with `confirm.VerifyAnswer` (a forged approval fails the request
     `internal`), stores the envelope, sets `approved`, wakes the poll with `envelope`;
   - `denied` → `denied`; `expired` → `expired`; `no_devices` (H10) → `no_device`;
   - `failed` with the reason `mismatch`, `receiver_changed`, `receiver_key`, `open` or `too_large` → `failed` with
     that reason as the code (visible in `vault_wait`'s sentence); `refused` `rate_limited` (the hub's own
     confirmation limits, §6.4) → `failed` (`too_many_confirmations`); any other `failed` or `refused` → `failed`
     (`internal`), the hub's reason logged without content (`refused` `invalid` with a hint to check the clock).
   Repeats are ignored, and so is any result for a request that is not waiting for one. On `denied`, `expired` and
   every failure vault sends `cancel` to the receiver so it destroys the key.
5. When the request reaches `done` or `needs_code`, the record joins the receiver's `known` (which only
   `vault_aliases` reads, §6.1) and its last use is set. A `tab` in that report is kept on the request and given to the
   assistant by `vault_wait` (§6.3, §9.7).

The `context` vault puts in the bundle (compact JSON, **printable ASCII**, at most 1 KiB; C2 carries it unchanged into
the envelope and shows it nowhere):

```json
{"v":1,"req":"lr_x9…","rcv":"rcv_a1…","alias":"bank.example","target":"paseo:ag_123/tab_456","exp":1765480120}
```

`exp` = the confirm's `expires_at` + 60 s (the latest moment the envelope may be taken, §7.1). `vaultd` checks every
field (§9.5). vault's JSON is ASCII by construction (aliases, ids and targets are ASCII).

**Other confirmations.** *Show* (`vault:show:<random>`): the record's bundle with `bundle.show` 30 (H8) and the site
and the bound alias as `expect`; nothing returns. *Re-pair* (`vault:rp:<random>`): no bundle, 5 min, lines show the new key's fingerprint
(§8.7). **Alerts**: a pick (`vault:pick:<request id>`, urgent unless another pick of the person is waiting, L5), a
tripwire (`vault:trip:<receiver id>`, urgent), a replaced re-pair (`vault:rpx:<random>`, urgent, §8.7), a forged call
(`vault:capsig:<random>`, at most one an hour per receiver, §8.9) and a
`vault:noshow:<random>` for a reveal of an alias that does not exist.

### 7.3 Pick

For an alias or site that matches no record (an alias that does not exist, a site no record names, `recent` when the
person has no recent record), or a site that more than one record names exactly (D8: a request with exactly one
match goes direct, §7.2):

1. vault sends an `alert` to the person (`id` `vault:pick:<request id>`, no `url`, so a tap opens the vault
   screen): title `Pick a login for <receiver>`, body `Asked for “<requested>”. Code <code>.` `requested` is the
   alias, or the site's origin, cleaned and cut to 64 characters. It is urgent (it pushes) only when no other
   request of the person is waiting for a pick; otherwise it waits quietly with the screen (L5).
2. The screen shows the pick as its attention card, whose form `pick` offers the candidates (§5): the record the alias
   names (for `recent`: the recent record) when it exists, then exact site matches, then loose matches, then the most
   recently used records, without repeats, at most 19 in all (a `choice` takes 20 options, the last is "None of
   these"). The person may also add a record first (form `add`) and then pick it.
3. A candidate sent with the form → the request continues as **direct** with that record (key, confirm with Face ID).
   The record joins `known` when the request reaches `done` (or `needs_code`).
4. "None of these" → `denied`. Nothing chosen within 5 minutes → `expired`.

The assistant's view is the same in both paths: `waiting` until the confirm's outcome. Only the time to `expired` of a
request nobody answers differs (about 2 minutes direct, 5 for a pick): an accepted leak, THREATS 4.15.

### 7.4 Sign-up requests (v1.4)

A sign-up is a request of kind `signup`: its `site` is the origin, it keeps the assistant's login (cleared when it
ends), its wanted alias and rules, the receiver's field rules, the alias it binds and the sign-up key (§3). It has
**no probe round** (nothing in it depends on the person's records, so the probe's purpose, THREATS 4.15, does not
apply) and **never moves `recent`** (an assistant must not be able to steer `vault_login("recent")`).

```
created ──▶ keying (round 2: key_needed with mode signup, site, login) ──key with mode signup──▶ confirming ──approved──▶ approved
keying ──report (the pre-check's refusal)──▶ wrong_site | target_gone | no_signup_form | login_mismatch | password_rules | failed
keying ──key without mode signup──▶ failed (receiver_outdated)
approved ──envelope taken──▶ filling ──report──▶ signed_up | signup_unclear | wrong_site | no_signup_form | login_mismatch | password_rules | target_gone | not_accepted | failed
any open state ──▶ denied | expired | receiver_offline | no_device | failed
```

| State | Ends after | Then |
|---|---|---|
| `keying` | 20 s without a key or a report (the pre-check reads the tab first) | `receiver_offline` |
| `confirming` | the confirm's `expires_at` (2 min) and a minute | `expired` (or the hub's result) |
| `approved` | 60 s without the envelope being taken | `receiver_offline` |
| `filling` | 75 s without a report | `failed` (`no_report`) |

**The key.** A receiver that pre-checked the tab publishes the round-2 key with `mode: "signup"` and the new-password
field's rules (§8.6). A key without the mode comes from a receiver that predates sign-ups, which would take the
envelope for a login's: the request ends `failed`/`receiver_outdated` and its key is cancelled, before the phone
rings. A login's key that carries a mode ends that login `failed`/`internal`.

**Password rules** (`genRule`): what vault asks the phone to make, from the assistant's `rules` and the receiver's.

1. `passwordrules`, a subset of Apple's Password Manager Resources grammar: parts split on `;`, each `name: value`
   (names in lower case). vault reads `minlength`, `maxlength`, `max-consecutive` and `required` and `allowed` (the
   classes `lower`, `upper`, `digit`, `special`, `ascii-printable`, `unicode`, or a custom `[…]` set). Other properties
   are ignored; a part that does not parse makes the whole attribute ignored (the receiver checks `minlength`,
   `maxlength` and `pattern` again at the fill).
2. `min` = the larger of the field's `minlength` and the attribute's; `max` = the smaller non-zero of the field's
   `maxlength` and the attribute's, 0 above 64. `max` of 1 to 7, `min` above 64, or `min` above `max` → `password_rules`.
3. The allowed characters are every `required` and `allowed` class (every character when the attribute names none);
   they MUST hold all of lower, upper and digit, else `password_rules`. The symbols are the assistant's, lowered to
   `extended` when the allowed characters hold all of `!#$%&*+-=?@^_`, else `basic` when they hold `-`, else `none`.
4. Every `required` property must be met by every password the phone can make: a whole class of lower, upper or digit
   always is; a dash by `basic`; all the extended symbols by `extended`; otherwise `password_rules`.
5. `max_consecutive` = `max-consecutive` clamped to 1–9; `length` = the assistant's. The field's `pattern` never goes
   to the phone: it is page text, and the phone's regex engine runs it with no time limit (a pattern that backtracks
   badly would stall the approval). The receiver checks the password against it at the fill (`password_rules`,
   nothing sent); the cost of a rare pattern the password misses is one Face ID. The phone applies its floor
   (`max(8, min(12, max))`: 12, or the site's cap when that is between 8 and 12) and keeps only uniformly random
   candidates that fit; vault never lowers it.

**The confirmation** (in the same write as the key, as for a login): `genRule`; the alias (§4.3); the budget (§6.4);
then the item, checked with `confirm.CheckItem`: `id` `vault:<request id>`, `requires` `device`, the code, `title`
`Create a login on <host>?`, `lines` `Through: <receiver>`, `Agent: <label>` (when the key carried one), `Asked by:
<client>` (no site or login line: the phone shows what the mint seals), and `mint`:

```json
{"form": "add", "values": {"login": "alice@example.com"},
 "generate": {"password": {"length": 20, "symbols": "basic", "max": 32}},
 "bound": {"site": "https://example.com", "alias": "example.com"},
 "receiver": {"id": "rcv_…", "name": "macbook-pro", "identity": "B…", "key": "B…", "key_exp": 1800000300,
              "key_nonce": "lr_x9…", "key_sig": "…"},
 "context": "{\"v\":1,\"req\":\"lr_x9…\",\"rcv\":\"rcv_…\",\"alias\":\"example.com\",\"target\":\"paseo:ag_1/tab_2\",\"exp\":1800000180,\"mode\":\"signup\"}"}
```

The context is a login's with `"mode":"signup"` (a login's context is byte for byte what it was). The hub refuses a
mint whose `values` name a password field (`CheckMintForms`): a password is only ever made by the phone.

**The result.** `approved`: `confirm.VerifyAnswer` (v2; a failure ends `failed`/`internal`). A mint rings every phone
of the person that can make one; when the receiver pinned a phone (§8.3) and another one approved, the request ends
`failed`/`device_changed` before anything is written or handed out (the receiver would refuse the envelope and stay
"pair again"; the password was never used), and `vault_wait` says `The owner approved on another iPhone than the one
this receiver was paired with, so nothing was filled and no login was saved. Ask the owner to approve on the iPhone
the receiver was paired with, then call vault_signup again.` Then, in the same write,
a record `{alias, site: origin, origins: [origin], form: add, bundle: the phone's, bound: alias, device:
BundleKID(bundle), signup: {state: pending, at, client, receiver, name, key}}`, the request `approved` with the
envelope, the receiver trusted. The records may pass 500 by the open sign-ups (at most 3). `denied`, `expired`,
`refused` as for a login; `failed` with the phone's reason (`rules` → `password_rules`); `no_devices` → `no_device`
and an alert to the person (`vault:nodev:<request id>`): `No iPhone of yours can create logins. Update the Family Hub
app, then ask again.`

**The record when the request ends:**

| End | Request status | Record |
|---|---|---|
| report `signed_up` | `signed_up` | `new`; joins the receiver's `known` (the other `unclear` and `new` records of the same sign-up key stay until one's first `done` login, below) |
| report `signup_unclear` | `signup_unclear` | `unclear`; joins `known` |
| report `wrong_site`, `no_signup_form`, `login_mismatch`, `password_rules`, `target_gone`, `not_accepted` | the same | deleted (nothing was sent) |
| report `envelope_invalid`, `backend_unavailable`, `timeout` | `failed`/<outcome> | deleted (a sign-up's `timeout` means nothing was sent, §9.7) |
| any other report (a login's outcome) | `failed`/`internal` | `unclear` |
| approved on another phone than the receiver pinned | `failed`/`device_changed` | none (never written) |
| approved, the envelope never taken (60 s) | `receiver_offline` | deleted |
| filling, no report (75 s) | `failed`/`no_report` | `unclear` |
| the receiver revoked | `failed`/`receiver_revoked` | deleted while approved, `unclear` while filling |
| the person deleted the login | approved: `failed`/`record_gone` (the key is cancelled, nothing is filled); filling: as reported | — |

**Replace only on the first `done`.** A new attempt for the same site and login gets its own alias (`example.com-2`)
and replaces an unconfirmed record only when a login with the new one went through: its first `done` deletes every
**other** record of the same sign-up key that is `unclear` or `new` (SR-C L2, SR-D L1: a `signed_up` record whose
password the site never set would otherwise stay a working-looking login; one still `pending` stays; until then,
`signed_up` deleted the `unclear` ones). Replacing at the
approval could drop the one password a site did take (it registered, but its page kept the form), and so could
replacing at `signed_up`: a site that took the earlier attempt may answer the later one with a page that reads
`signed_up` (an enumeration-safe "check your inbox", "that e-mail has an account" without a password field, a code
step to the existing account). Until then both are kept and marked.

## 8. Receiver API

### 8.1 Transport

Every call is `POST https://<hub>/api/vault/public/v1/<op>`; the hub's public sub-path forwards it to the module as
`POST /api/public/v1/<op>` with the `X-Hub-Public` header (the module's `http.api` is `/api`, and nothing else under
`/api` is served). vault verifies `X-Hub-Public` first (401 without it, hub contract), then authorizes by the body. Ops:
`pair_start`, `pair_wait`, `poll`, `key`, `report`, `repair`, `unpair`; any other op answers `404 not_found` (so does
`pair`, the pairing of v1.0, removed in v1.1: an older `vaultd` must update). Bodies are at most 8 KiB (the
hub's limit); every body of this protocol is under 2 KiB. Answers are JSON, `Content-Type: application/json`.

Request body:

```json
{"p": "<base64url of the payload JSON bytes>", "s": "<base64url of the 64-byte signature>"}
```

The signature is ECDSA P-256 SHA-256 over the ASCII bytes `fh-vault/v1\n<op>\n<p>` (the base64url text of `p`, so no
JSON canonicalisation is needed). The payload JSON is at most 4096 bytes. vault decodes `p` only to find the key that must verify it (`rcv`'s
current identity key; for `pair_start`, `pair_wait` and `repair` the `pub` in it), verifies the signature, and acts on
no other field before that.

Payload fields common to every op but `pair_start`, `pair_wait` and `repair`:

| Field | Meaning |
|---|---|
| `rcv` | the receiver id |
| `cap` | the capability |
| `ts` | Unix seconds; accepted within ±120 s of vault's clock |
| `n` | 16 random bytes, base64url; a `(rcv, n)` seen in the last 5 minutes is refused |
| `inst` | optional: the random id of the `vaultd` process (16 to 32 base64url characters), new at every start; a sealed receiver sends one id for good, kept in its sealed state (§8.10). Limits are kept per `(rcv, inst)` and two instances calling in turns trip the wire (§8.9 rule 5). A receiver that sends none counts as the instance `""`. |

vault authorizes a call when: `rcv` names a receiver of this vault that is not revoked; SHA-256(`cap`) equals the
stored hash (constant-time); the signature verifies with the **current** identity key of that receiver; `ts` and `n`
pass. An unknown receiver runs a dummy verification so that the answer's timing is the same. A known receiver's call
whose capability and signature are both wrong is refused before any store read, against the identity key and
capability hash of its last authenticated call kept in memory (L4); everything else takes the full check. A call of a
revoked generation must pass `ts` and `n` too before anything else happens (L1). Otherwise:

| Answer | When |
|---|---|
| `403 {"error":"denied"}` | anything unknown or wrong. The same body and, as far as practical, the same timing for every cause. |
| `403 {"error":"revoked"}` | only to a call whose capability and signature are right for a revoked receiver (the capability's hash is kept 30 days for this, §8.8). `vaultd` stops and says so. |
| `400 {"error":"invalid"}` | a body that is not `{p, s}`; a payload that is not JSON; after the signature checked, a payload whose fields break this protocol |
| `429 {"error":"rate_limited"}` + `Retry-After` | vault's own limits (§8.8) and the cap of pending pairings (§8.3); the hub's own 429 looks the same to `vaultd` |
| `404 {"error":"not_found"}` | an unknown op |

Hub limits to fit (public sub-path): per client address 30 POST a minute, burst 10. `vaultd` makes about 2.5 POST a
minute while idle (one held poll every ~25 s) and 2–3 more per login.

### 8.2 Payloads by op

| op | Payload (besides the common fields) | Answer 200 |
|---|---|---|
| `pair_start` | `pub` (the new identity key, X9.63), `name` (a suggestion: the computer's name), `backends` (e.g. `["paseo"]`), `mode` (`keychain`, `memory` or `sealed`, §8.10, §9.1), `ts`, `n`, `inst`? — no `rcv`/`cap`; signed by the key in `pub` | `{"code","expires_at","hub"}` |
| `pair_wait` | `pub`, `wait` (0–25 s), `ts`, `n`, `inst`? — signed by the key in `pub` | `{"status":"waiting"}` / `{"status":"confirming","name"}` / `{"status":"paired","name","rcv","cap","fingerprint","hub","device","ticket"?}` (`ticket` in memory mode only) / `{"status":"denied"}` / `{"status":"expired"}` / `403 denied` |
| `poll` | `wait` (0–25 s) | `{"events":[…]}` |
| `key` | `req`, `round`, `kid` (= `confirm.KID(pub)`), `pub` (short-lived key, X9.63), `not_after`, `sig` (identity signature over the key statement), `label`? (the receiver's name for the target, §8.6), `mode`? and `rules`? (a sign-up's, v1.4, §8.6) | `{}` |
| `report` | `req`, `outcome`, `detail`?, `tab`? (§9.7; `tab` only after `done`, `needs_code`, `login_sent` or `captcha`, `wire.TabSyntax`); a sign-up may report in `keying` (§8.6) | `{}` |
| `repair` | `old` (the previous receiver id), `ticket`, `name`, `pub` (the new identity key), `wait` (0–25), `ts`, `n` — signed by the new key | `{"status":"pending"}` / `{"status":"approved","rcv","cap","ticket","fingerprint","device"}` / `403 denied` |
| `unpair` | — | `{}` (the receiver is revoked) |

Syntax `vaultd` enforces on answers: `code` exactly `wire.PairCode` of its own key's fingerprint; `rcv`
`^rcv_[A-Za-z0-9_-]{22}$`; `cap` and `ticket` 43 base64url characters; `fingerprint` exactly `confirm.Fingerprint` of the
key it sent; `device` a P-256 key (65-byte point, base64url); `name` the receiver-name syntax. The `hub` of `pair_start`
and of a `paired` answer is the hub's `HUB_ISSUER` (§3): a plain `https` URL (`http` only for a loopback host) without
user info, query, fragment, trailing slash or white space; `vaultd` refuses a pairing whose answer names anything else.

### 8.3 Pairing

Pairing (v1.1) starts on the receiver and ends with one Face ID on the phone. The pairing code is the receiver's key
fingerprint, so the phone checks the key it is asked to trust against what the person scanned or typed: nobody
compares fingerprints by eye, and nobody types a name or a code on the Mac.

1. **`pair_start`.** `vaultd` makes a new identity key (in memory until the pairing ends) and calls `pair_start` with
   it, a suggested name (the computer's name), its backends and its mode. vault checks the signature (proof of
   possession), `ts` and `n`, the mode (`keychain`, `memory` or `sealed`), and that `backends` is a non-empty list of
   known prefixes (`paseo`, `browser`) without repeats (`400 invalid` otherwise). It keeps a **pending pairing** under
   the code `wire.PairCode(confirm.Fingerprint(pub))`: the key, the suggestion cleaned to the receiver-name syntax
   (lower case, any other character a dash, cut to 32 characters, starting with a letter; `receiver` when nothing is
   left), the backends and the mode, sealed (§4.1); no person; expiry **10 minutes**. It answers
   `{"code","expires_at","hub"}`.
   The same key again refreshes the expiry and answers the same code (a pairing already bound answers its code and
   changes nothing). At most **500** pending pairings that have not expired exist in the whole module: past that a new
   key makes the **oldest unbound** one (by its first `pair_start`; a refresh does not make it younger) expire at once,
   and that one's `pair_wait` answers `expired` (SR3 L3: pending pairings nobody enters never block new ones). Only
   when every one of the 500 is bound does a new key get `429 rate_limited` (`Retry-After: 60`). Expired ones are
   dropped once a minute.
2. **The receiver shows the code**: `XXXX XXXX XXXX XXXX` and a QR code of the 16 characters (§10, §9.2), and calls
   `pair_wait`.
3. **The form `pair`.** On the phone the person opens the vault screen's **New connection** (the form `pair`: one
   required text field `code`, `scan: qr`, `pins: receiver`, label "Connection code") and scans the QR or types
   the code. The app keeps what it sent for 10 minutes (hub contract G-PIN). vault takes the value through
   `wire.NormCode` and:
   - it does not match `wire.PairCodeSyntax` → field error `invalid` (`Enter the 16 letters and digits the computer
     shows, or scan its QR code.`);
   - no pending pairing has that code, or it expired, or a person bound it already → field error `not_found`
     (`No computer is waiting with this code. Press Connect on the computer again and scan the new code.`). These
     **misses** count per person: after **10 in an hour** the form answers `429 rate_limited` (`Too many codes that
     match no computer. Try again in an hour.`), for a right code too. Codes are 80-bit fingerprints of keys nobody but the receiver
     has seen; the limit keeps the form from being a cheap probe, it is not what protects the code;
   - the person's confirmation budget (§6.4) is spent → `429 rate_limited` (`Your iPhone already got the most
     approval requests for 10 minutes. Try again in a few minutes.`), and the code stays free.

   Otherwise vault **binds** the pending pairing to (account, person) (a versioned write: of two people entering one
   code at once, one gets `not_found`) and then, **in one write of the person's state**, creates the receiver and asks
   the phone to trust it:
   - the receiver: a new id, the name (the cleaned suggestion, or with `-2`, `-3`… when a live receiver of the person
     has it, cut to stay within 32 characters), identity = `pub`, the backends, the mode, `trusted: false`, a new
     32-byte capability (its hash in the receiver; the capability itself, and for `mode: memory` a re-pair ticket,
     kept in clear in the sealed state until the receiver fetched them, step 5; a keychain or sealed receiver gets no
     ticket);
   - the trust confirmation (hub contract A1, `OutboxItem.Trust`, no bundle): id `vault:pair:<rcv>`, kind `confirm`,
     `requires: device`, title `Pair <name>?` in the person's language, one line `For: Paseo` (the backends; no
     code line: the phone checks the code itself, A5), `code` the first 4 characters of the fingerprint, 5 minutes,
     `trust {id: rcv, name, identity: pub}`. It counts against the person's confirmation budget.

   If that write fails the binding is undone, so the code works again. The form answers with the toast
   `Confirm on your iPhone.` A receiver waiting for its decision is not on the screen, cannot make any call (its
   capability is still vault's alone, and vault refuses it anyway), and `pair_wait` answers `confirming` with its
   name.
4. **The phone** (hub contract A5, G-PIN): it approves only on a **machine match** (SR3 H1). When what this phone sent
   in the form equals `NormCode(Fingerprint(identity))` it shows `Pair <name>?` with "Matches the code you entered",
   and Approve (Face ID) pins `identity` for (hub, `vault`, rcv), the same pin a bundle confirmation uses, so no login
   of this receiver asks to trust it again. A different code kept → "This is not the code you entered", Approve
   disabled. Nothing kept (the form was sent from the web or another phone, or more than 10 minutes ago) → the sheet
   asks the person to scan the Mac's QR or type its code on the sheet, and Approve stays disabled until that matches;
   there is no comparison by eye. The app never prefills a `pins` field (it ignores any `value` the form brings, and
   the hub drops a module's prefill), and refuses a later read of the form `pair` that lost `pins`. The sheet lists the
   module's trusted receivers, warns on one with the same name, and says that the receiver will receive the logins the
   person approves. Only phones that registered the `trust` confirmation feature get it; when none can, the result is
   `no_devices` at once.

   **In place (the polished app).** The form's answer names the trust confirmation (`confirm` = `vault:pair:<rcv>`,
   §5), and the app turns the pairing sheet itself into it. Before Face ID the compact view shows the hub's module
   label, the app's own sentence with the name to be pinned ("Connect “<name>”?", the module's title under it) and
   that the computer will receive the logins the person approves (SR1 C-M2). When the code was scanned by this sheet's
   camera less than 10 s before and matches, with no warning, Face ID starts by itself: a first pairing then has **no
   tap left after the scan** (THREATS §4.13). Typed or pasted codes, a cancel, VoiceOver or a scene that left the
   foreground keep the Approve button. An app that ignores `confirm` shows the toast and the push as before.
5. **The result of `vault:pair:<rcv>`.**
   - `approved`, checked with `confirm.VerifyAnswer` → the receiver is `trusted: true` and keeps
     `device = Confirm.DevicePub`, the signing key of the phone that approved. `pair_wait` answers `paired` with
     `name`, `rcv`, `cap`, `fingerprint`, `hub` (`HUB_ISSUER`), `device` (and `ticket` in memory mode), the same answer
     for **2 minutes** or until the receiver's first authenticated `poll`, whichever comes first. Then the capability
     in clear leaves the state and the pending pairing is deleted: `pair_wait` answers `403 denied`. `vaultd` checks
     the answer (§8.2), stores the pairing with `device` as its one pinned phone (§9.5) and polls.
   - `denied`, `failed`, `no_devices`, `refused`, or an approval that does not verify → the pending pairing ends
     `denied` and the receiver is deleted (its confirmation leaves the outbox if the hub has not taken it).
     `no_devices` also sends the person an alert: `No iPhone of yours can approve a pairing. Update the Family Hub
     app, then pair again.`
   - `expired`, or no result within the confirmation's 5 minutes and 1 more → the pending pairing ends `expired` and
     the receiver is deleted.

`pair_wait` is held up to `wait` seconds while its answer equals the one vault **last gave for that code** and is
`waiting` or `confirming`: it answers at once when a person enters the code (also when that happened between two
calls, or before the first one), and again when the phone decides. The last answer is kept in memory for 2 minutes;
without one (a restart, a first call) it counts as `waiting`. vault looks the pairing up before it keeps anything for
the call, so a key that never called `pair_start` leaves nothing in memory. Its answers:
`waiting` (unbound), `confirming` (`name`), `paired` (as above), `denied`, `expired` (also an unbound pairing past its
10 minutes, until it is dropped); `403 denied` for a key that never called `pair_start`, a pairing already fetched or
dropped, a deleted person's. Limits: 30 `pair_wait` a minute per key, 2 held at once per pairing (`429`).

A restart of `vaultd` during a pairing loses its key: the pairing lapses and the person starts again. The v1.0
pairing (`pair` with a code the vault screen showed) is gone; receivers paired with it keep working.

### 8.4 Capability

The capability names the receiver generation and is the bearer half of every call; the identity signature is the
possession half. Neither alone authorizes anything. It never expires; it ends with a revoke or a re-pair. It is never
logged by vault or `vaultd`, never shown, and travels only inside signed bodies (never in a URL), in clear inside them:
the hub and Cloudflare in front of it see it. With the capability alone nobody can make a call, and since this version
a call with the capability and a wrong signature only alerts the person (§8.9 rule 2, retired as a revocation; L2).
Sending `HMAC(cap, op‖p)` instead is a later protocol change.

### 8.5 The long poll and online state

`poll` with `wait` holds the call until an event is ready or `wait` passes (vault's own maximum 25 s, under the hub's
90 s). A receiver is **online** while a poll is held, and for 40 s after one ended; this state is in memory, so after a
module restart receivers count as offline until their next poll (seconds). The screen does not say so: for the first
40 s of a process it shows a receiver that polled until the restart (by its stored last-seen time) as it was, `online`.
A newer poll of the same receiver answers the older one at once with no events. A poll writes the person's document only when it hands out events or once a
minute (the receiver's last-seen time). A held poll sleeps until the person's state changes or its next timeout is
due; it never reloads the state on a clock (L4). `vaultd` takes five empty answers in a row that each came back in under a
second as another copy polling (`last_error: poll_superseded`, a warning in its log, a 30 s wait).

Events, oldest first, at most 20 per answer:

```json
{"events": [
  {"type": "key_needed", "req": "lr_x9…", "round": 2, "not_after": 1765480300, "target": "paseo:ag_123/tab_456"},
  {"type": "envelope", "req": "lr_x9…", "envelope": "<C2 envelope, base64url>"},
  {"type": "cancel", "req": "lr_x9…", "round": 1},
  {"type": "revoked"}
]}
```

- `key_needed` repeats in every answer until a key for that request arrives or the request ends. `target` is the
  request's target (since this version), so that the receiver can name it in its key (§8.6). A sign-up's (v1.4) also
  carries `"mode": "signup"`, `site` (the origin the phone binds into the new login) and `login` (the new account's):
  vault's texts, not the phone's, which the receiver uses for its pre-check only (§9.4) and checks again in the
  envelope at the fill. A receiver MUST publish nothing for a `mode` it does not know, and nothing for a sign-up whose
  `site` is not exactly one origin or whose `login` is not 1–256 bytes without NUL or control characters.
- `envelope` repeats until vault gets a `report` for that request or the request leaves `approved`/`filling`; vault
  sets `filling` when it first hands the envelope out. The envelope is deleted on the report or at expiry, whichever
  comes first; vault never keeps one longer.
- `cancel`: destroy the key of that round (without `round`: every key of the request). Sent for the probe key, and
  when the request ends before the envelope.
- `revoked`: stop, wipe the pairing, say so.

### 8.6 Publishing a short-lived key

`vaultd` generates a P-256 key pair, keeps the private part in memory only, and calls `key` with the public part, its
`kid` (`confirm.KID`), the event's `round`, `not_after` and the identity signature over the key statement (§3). vault
asks for `not_after` = now + 300 s in `key_needed`; `vaultd` takes it from the event when it is in the future and at most
5 minutes plus 2 minutes of clock skew ahead. vault checks the statement (signature, receiver id, nonce = `req`,
`not_after` in the future and within that bound) and the `kid` before using the key. A key for round 2 must outlive
the 2-minute confirm (`not_after` at least now + 150 s), otherwise it is cancelled. A round takes exactly one key; see
§8.9 for a second one. Only the key of the latest round is used. `vaultd` makes one key per (request, round); a
repeated `key_needed` gets the same key again (no faster than every 3 s), also after a network failure.

`label` (optional) names the target for the person: 1 to 48 characters without quotes, angle brackets, control or
bidirectional formatting characters (`wire.LabelSyntax`). `vaultd` sends the title of the Paseo agent that made the
target with `vault_target` (§10); vault keeps a valid label of the round-2 key on the request and shows it on the
confirmation as `Agent: <label>`, and drops an invalid one.

**A sign-up's key (v1.4).** The receiver answers a sign-up's `key_needed` only after its pre-check of the agent's tab
passed (§9.4), with `"mode": "signup"` (an echo of the event's) and `rules`: the new-password field's constraints,
never a value: `{min_length, max_length, pattern, password_rules}` (the field's `minlength`, `maxlength`, `pattern`
and `passwordrules`, each left out when absent; vault ignores `pattern`, §7.4). `rules` is in the call's signed body,
not in the key statement.
vault refuses (`400 invalid`) a `mode` other than absent or `signup`, lengths outside 0–4096, and a `pattern` or
`password_rules` over 512 bytes or not UTF-8; the payload limit stays 4096 bytes. A sign-up's key without the mode
ends the request `receiver_outdated` (§7.4). When the pre-check refuses, the receiver publishes no key and reports
instead, with the request still in `keying`: `wrong_site`, `target_gone`, `no_signup_form`, `login_mismatch`,
`password_rules` or `backend_unavailable` (then `failed`/`backend_unavailable`) end it at once and cancel its keys;
any other outcome is ignored there. A sign-up's report never hands a tab over (`tab` is dropped): the fill is in the
agent's own tab.

### 8.7 Re-pairing after a restart (memory mode)

A `vaultd` in memory mode (tests, or a server where nothing can be kept sealed, §9.1) keeps nothing useful on disk:
only the **re-pair ticket** and the non-secret `{hub, issuer, name, receiver id}`. After a restart it has a new
identity key and no capability. It re-pairs at once, with no waiting period.

1. `vaultd` calls `repair` with the old receiver id, the ticket and the new public key, signed by the new key.
2. vault checks the ticket's hash against that receiver and that it is not revoked. It does **not** look at whether the
   old generation is online: it creates the pending re-pair, ends the old generation's held poll, and answers
   `pending`. A held `repair` call asks the person at most once: it waits for the result and never writes another
   confirmation on its own wake-ups (M4). A second `repair` with a different new key while one is pending replaces the
   pending one (its confirm leaves the outbox if it was not taken yet): the new confirmation names the replaced key
   (`It replaced a request with key <fingerprint>: two copies may be running.`) and an urgent alert says two copies
   asked. One ticket causes at most 3 re-pair confirmations in 10 minutes (then `429`). A re-pair confirmation counts
   against the person's confirmation budget (§6.4): while it is spent, the call that would ask gets `429` with
   `Retry-After` until it has room, and nothing is asked.
3. vault writes a `confirm` without a bundle (H7) to the person: title `Re-pair <name>?`, lines `It restarted and has a
   new key.`, `Key <fingerprint>` (the newest key), the replaced key's line when there is one, `Approve only if you
   expect this.`, `requires: device`, 5 minutes. The screen shows
   it on the connection's row. `vaultd` keeps calling `repair` (long poll, `wait` 25).
4. Approved (checked with `confirm.VerifyAnswer`) → vault creates a **new receiver generation**: a new receiver id (so
   the phone's TOFU sees a new receiver and asks to trust its key at first use, H6), carrying over the name, backends
   and `known`; it revokes the old id (reason: superseded). The next `repair` call, signed by the new key, is answered
   `approved` with the new id, a new capability and a new ticket (a lost answer can be fetched again until the new
   generation's first authenticated call, which also clears the old ticket). Since v1.1 the answer also carries
   `device`, the signing key of the phone that approved the re-pair (`DevicePub` of its decision, kept as the new
   generation's device): `vaultd` pins it in place of the old one (an answer without it keeps the pin). `vaultd`
   writes the new ticket (replacing the old file) and goes on; the `issuer` carries over.
5. Denied or expired → the old receiver is revoked (a ticket used without the person's yes is a sign of theft);
   `repair` answers `denied`. `vaultd` stops and asks for a new pairing. Refused `rate_limited` by the hub → nobody
   decided (the confirmation never reached the person): the pending re-pair is dropped, nothing is revoked, and the
   receiver's next `repair` call asks again.

A ticket is useless alone: it can only ask the person, at a moment they did not expect, and it trips the wire while the
real receiver runs (§8.9, rule 4). A quick restart of the one real receiver never trips it: the old process is gone and
makes no call. Keychain and sealed receivers (§8.10) get no ticket and never re-pair: their identity survives
restarts, and their `repair` is answered `403 denied` (nothing is asked, nothing is revoked).

### 8.8 Revoking

A receiver is revoked by: the person (screen action **Disconnect**), `unpair` from `vaultd`, a denied re-pair, the
tripwire, person delete, account delete. Revoking clears `known`, the ticket hash and the pending re-pair, ends the
receiver's open requests (`failed`, `receiver_revoked`) and deletes their envelopes. **The capability hash is kept for 30
days** so that the next call with the right capability and the right signature is answered `revoked` (a wrong one is
answered `denied`, like an unknown receiver); the receiver record is deleted 30 days after the revocation. The phone
keeps its pin of that receiver id until the person uses "Forget" in the app; a new pairing is a new id anyway.

vault's own limits per receiver and `vaultd` instance (`inst`, §8.1; M2: a copy spends only its own): `poll` 30 a
minute (a login makes four or five quick polls, because events come back at
once; a held poll ends every 25 s), `key` and `report` 10 a minute, `unpair` 6 a minute; at most 6 instances of one
receiver within 10 minutes (a seventh is answered `429` until older ones age out). `repair` 40 per 10 minutes
(counted per old receiver id), and at most 3 re-pair confirmations per ticket in 10 minutes (§8.7). Pairing (§8.3):
500 pending pairings in the module (the oldest unbound one makes room), 30 `pair_wait` a minute per key, 10 codes an
hour per person that match nothing. The in-memory counters of these limits are swept once a minute: a key with no
event left in its window is forgotten.

### 8.9 Tripwire

Two live copies of one receiver mean its identity key and capability were copied. vault revokes the receiver and
sends the person an urgent alert, `Vault revoked “<name>”: two copies of it were running. Pair it again if this was
you.`, when:

1. a second `key` for the same request and round carries a **different** short-lived key (a repeat of the same key is fine);
2. (retired: a call with a correct capability and a wrong signature only alerts the person, `vault:capsig:<random>`,
   at most once an hour per receiver, and is denied. Every hop sees the capability, L2, so it proved no copy and let
   anyone on the path revoke the receiver.)
3. a **fresh** call arrives (`ts` and `n` pass), with the right capability and signature, from a **superseded**
   generation (an old one after a
   re-pair): the new generation is revoked and the old one is answered `revoked`;
4. the **old generation makes an authenticated call while its re-pair is pending**: both copies are provably alive.
   (This replaces the first draft's "a `repair` arrives while the current generation is online", which would have
   tripped on every quick restart: a held poll counts as online for 40 s.)
5. **two instances call in turns**: an instance id (`inst`, §8.1) that calls again after another instance of the same
   receiver called, within 10 minutes. One `vaultd` calls strictly in turn from one instance, and a restarted one
   never comes back to its old id, so this is a second copy running alongside (M2). A copy that spent its own limits
   cannot hide this: the real receiver's next call trips it. A sealed receiver (§8.10) sends one id for good: its
   restarts and swaps are one instance, and another id that calls in turns with it trips this rule as for any
   receiver. A copy made from its sealed state carries the same id, and this rule cannot tell it (§8.10).

The request in flight ends as `failed` (`receiver_revoked`) and its envelope, if any, is deleted. The alert and the
`revoked` badge stay on the screen for 7 days.

### 8.10 Sealed receivers (a server)

A **sealed** receiver runs on a server and keeps its identity sealed at rest: its identity key, its capability, the
pinned phone's key (§9.5) and its instance id, encrypted on its own storage under a key it holds. It survives restarts
and swaps of its program without re-pairing. The browser module's main process is one, a receiver per person who
connects it: it keeps that pairing in the person's state on the module's volume (`/data`), sealed under keys derived
from the module's key-encryption key and the person (THREATS 4.17). It does not run `vaultd`; it speaks this API
itself, with the backend `browser` (targets `browser:<session>/<tab>`).

- **Pairing** as §8.3, with `mode: "sealed"` in `pair_start`. The `paired` answer carries no `ticket`, and vault keeps
  no ticket hash for it.
- **A restart or a swap** loads the sealed state and goes on with the same receiver id, capability, identity key,
  pinned phone and instance id: nothing to approve, no new generation, the same `known` logins.
- **No re-pair.** `repair` naming a sealed receiver is answered `403 denied`, whatever it carries: nothing is asked
  and nothing is revoked. There is no ticket to steal, and no re-pair confirmation that a stranger could raise and a
  denial of which would revoke the receiver (§8.7 step 5). A sealed receiver that lost its state is unpaired: the
  person connects it again (a new receiver; the old one stays on the screen until it is disconnected).
- **The instance id** (`inst`, §8.1) is made once and kept in the sealed state with the pairing (it may be the one
  its `pair_start` sent), the same in every process and on every call. vault remembers an instance for 10 minutes
  after its last call (§8.9 rule 5), so two processes with ids of their own that call in turns, as the old and the
  new process may for a moment during a swap, would trip the wire; with the one id they are one instance. Another
  id that calls in turns with it still trips rule 5. Limits are per `(rcv, inst)` (§8.8), so the processes of one
  sealed receiver share one budget.
- **One process polls at a time.** A sealed receiver MUST NOT poll from two processes at once. Two processes that
  poll together end each other's held poll in turns (§8.5) and may both see a request's `key_needed`; when both
  publish a key for one round, rule 1 revokes the receiver (§8.9). During a swap the outgoing process stops polling
  (and finishes its fill or lets it fail) before the incoming one polls.
- **On the screen** its row and its page have the lead `server` (§5); its states (online, offline, last seen, needs
  approval) are those of every receiver.
- **For the assistant** the browser module's targets come from its `browser_login` (§6.2), and on a `browser:` target
  `vault_wait` says that a page asking for a code, or one that moved on after the login, stays open in the person's
  browser session, to go on there (§6.3). The module polls for every paired person for as long as its main process
  runs, browser session or not, so Vault's screen and the module's own tab show the connection online alike (an older
  module polled only while the person's browser session ran). It publishes a key only for a target its
  `browser_login` bound in a session that still runs; for any other target it publishes none, so the person is never
  asked on the phone for a login that cannot be filled, and the request ends `receiver_offline` once its probe times
  out. `vault_login` on a `browser:` target while the module does not poll (it restarts, or an older module with no
  session) answers `receiver_offline` with a sentence of its own: start the session (`browser_start`) or try again
  in a few seconds (§6.6); and a request whose receiver stopped answering, or published no key, ends
  `receiver_offline` with: check `browser_status`, start the session again if it ended, and repeat the login (§6.3).
- **A copy of the sealed state** made with the key that seals it is the receiver itself: the same keys, capability and
  instance id. Whoever holds the module's volume and its KEK can make one: the hub's deployer, which made the KEK and
  runs the volume, the server's root, and anyone with a backup that holds the volume and the deployer's secrets. The
  tripwire is weaker against it than against a copied Keychain item: rule 5 cannot tell it from a restart, rules 3
  and 4 concern re-pairs, which a sealed receiver never makes, and only rule 1 trips, when both copies publish a key
  for one request and round. A copy that polls alongside can be the first to answer a `key_needed` (the first key is
  the round's: the other copy's next poll no longer sees it) and then receives that login's envelope once the person
  approves it, and opens it: approved logins leak to it, not only the module's sealed data. Accepted (THREATS 4.17).

## 9. vaultd

### 9.1 Modes and storage

| Mode | Where | Keeps | Restart |
|---|---|---|---|
| `keychain` | the Mac, under the owner's macOS user (R3): a child process of the Paseo plugin (`run --parent-watch`) or a LaunchAgent | one generic-password Keychain item: `{hub, issuer, name, rcv, cap, identity key (PKCS#8), the pinned device key}`; a non-secret `config.json` says which item, and keeps the last hub after an unpair | loads the item, goes on |
| `memory` | tests, or a server where nothing can be kept sealed | everything in memory; on disk only `{hub, issuer, name, rcv, backends, the pinned device key}` (`state.json`, public data) and the ticket (file `0600`) | re-pair at once (§8.7); the re-pair answer's `device` (the phone that approved it) replaces the pin, none keeps it |

`vaultd` has no `sealed` mode: the server receiver is the browser module's main process, a receiver of its own in mode
`sealed` (§8.10), and does not run `vaultd`.

`hub` is the address typed at pairing (it only reaches the hub); `issuer` is what `pair_start` and the paired answer
named, the string statements and envelopes are bound to (§3). The pinned device key is the signing key of the phone
that approved the pairing (pairing v2, D7); a pairing made by `vaultd` v1.0 keeps the keys its first logins pinned.

The Keychain item (service `vaultd`, account `<hub host>/<name>/<receiver id>`; `config.json` names it, and a config
from before names `<hub host>/<name>`) is created through Security.framework (cgo) with an access list whose only
trusted application is the `vaultd` binary, so another program of the same user gets the system's prompt, not the
data. `vaultd` never adopts an item (SR2 M3): a new pairing deletes whatever sits under its account (nobody knows the
receiver id before vault's answer) and adds its own item, then checks that its access list names `vaultd` alone; it
refuses to load or update an item whose access list lets any application decrypt without a prompt. A build signed
with a stable identity (Developer ID, `make sign`) keeps access across updates; the build the plugin makes on the Mac
is signed ad hoc, so macOS asks once after every rebuild ("Always Allow"; a Deny shows as `last_error:
keychain_denied`) (THREATS 4.19). Hardening for later: a Secure Enclave identity key (needs a signed, entitled build).

Nothing else of `vaultd` is written to disk: no envelopes, no short-lived keys, no values, no logs with values.

### 9.2 Command line

- `vaultd pair --hub https://hub.example.com`: pairing v2 (§8.3). A new identity key, in memory until the pairing
  ends; `pair_start` with the suggested name (the computer's name: `os.Hostname()` without `.local`, lower case,
  every other character as `-`, cut to 32; `mac` when that is no name) and the backends; then the terminal shows the
  code (the key's fingerprint, `ABCD EFGH IJKL MNOP`) and the same 16 characters as a QR code, and `pair_wait` runs
  until the phone approves (paired), denies (`pair_denied`) or the code lapses (`pair_expired`). Ctrl-C cancels. The
  code is never typed on the Mac. When a daemon runs, the pairing runs in it through its control socket; otherwise in
  this process (keychain mode). A restart during a pairing loses it (back to unpaired).
- `vaultd run [--parent-watch] [--backend paseo] [--paseo-home <dir>]`: the daemon.
  `--parent-watch` (child mode, the Paseo plugin): it exits cleanly when its stdin reaches its end, so it never
  outlives the plugin holding the pipe. `--paseo-home` (v1.1.2): Paseo's home directory, an absolute path, which names
  the Paseo daemon's owner socket (§9.6, v1.2.1); default `$PASEO_HOME` when it is an absolute path, else
  `$HOME/.paseo`. Only the Paseo backend uses it. (v1.2.1 dropped `--paseo <address>`.) In memory mode: `--state <dir>` for the state and the ticket; the first start pairs with the hub in
  `VAULTD_HUB` and writes the code to its log and its status; later starts re-pair with the ticket, without any wait.
- `vaultd status`: asks the running daemon over the control socket and prints its status (below).
- `vaultd unpair`: calls `unpair`, deletes the Keychain item or the state files; the hub stays in `config.json` for the
  next pairing. `vaultd forget` does that without telling vault (vault keeps the receiver until it is revoked on the
  screen).

Control socket (for the plugin and `vaultd status`): a Unix socket `<dir>/control.sock` (default
`~/Library/Application Support/vaultd`; directory `0700`, socket `0600`), one JSON object per line each way. A
stopping `vaultd` removes the socket file only while it is still the one it made (same file, same modification time),
so it never removes the socket of a `vaultd` that already took its place (SR3 L5):

| Request | Answer |
|---|---|
| `{"op":"status"}` | the status (below) |
| `{"op":"pair","hub"}` | `{}`: the pairing started (the status shows it); a second `pair` while one runs answers `{}` and keeps it. Or `{"error":"<code>"}`: `invalid` (the hub address, or vault's answer), `unreachable` (also a vault older than v1.1), `already_paired`, `rate_limited`, `store` |
| `{"op":"pair_cancel"}` | `{}`; the pairing in progress, if any, ends (state `unpaired`, no error) |
| `{"op":"target","target","label"}` | the status, or `{"error":"invalid"}`: records that the Paseo agent the target names made it with `vault_target`, for 30 minutes, with the agent's title as `label` (§9.6, §10) |
| `{"op":"unpair"}` | the status (a pairing in progress is cancelled too) |
| `{"op":"forget"}` | the status; local only |

Other error codes: `not_paired`, `unknown_op` (also for `trust_device` and `forget_device`, gone with pairing v2).

The status, the plugin's only view of `vaultd` (nothing secret):

```json
{
  "state": "unpaired | pairing | paired | repairing | revoked",
  "mode": "keychain | memory",
  "version": "v1.1.0",
  "hub": "https://hub.example.com",
  "name": "macbook-pro",
  "fingerprint": "ABCD EFGH IJKL MNOP",
  "device_fingerprint": "QRST UVWX YZ23 4567",
  "online": true,
  "pairing": {"code": "ABCD EFGH IJKL MNOP", "qr_png": "<base64 PNG>", "expires_at": 1765480120, "phase": "scan | confirm"},
  "last_error": "",
  "recent": [{"req": "lr_…", "outcome": "done", "at": 1765480000, "alias": "fakebank"}]
}
```

- `hub`: the current pairing's (or the pairing in progress), else the last one used (`config.json`); `""` when never
  set. `name` and `fingerprint`: the pairing's; while pairing, the suggested name (then the one vault gave, once the
  code is entered) and the pending key's fingerprint; `""` when unpaired.
- `device_fingerprint`: the pinned phone's (§9.5): the fingerprint of its signing key, as the app lists the person's
  devices, so that the person can compare the two once (SR3 H1); `""` when unpaired, while pairing, or for a pairing
  made by 1.0 that pinned several phones.
- `pairing`: only in state `pairing`. `code` is the pending identity key's fingerprint; `qr_png` a PNG (base64) of a
  QR code of exactly its 16 characters without spaces (error correction M, a quiet zone of 4 modules, 8 pixels per
  module; drawn by `rsc.io/qr`, vendored); `phase` is `scan` until a person entered the code, then `confirm` while the
  phone asks them.
- `last_error`: `store`, `keychain_denied` (macOS refused the Keychain), `device_changed` (§9.5), `revoked`,
  `unreachable`, `rate_limited`, `paseo_unavailable` (the last fill found Paseo down), `paseo_auth` (v1.1.2: Paseo
  refused the last fill's calls, §9.6), `pair_expired`, `pair_denied`, `pair_invalid` (vault's paired answer did not
  check out), `poll_superseded` (§8.5); `""` for none. A working poll clears the passing ones; `device_changed` stays
  until the next pairing, `paseo_unavailable` and `paseo_auth` until a fill reaches Paseo again.
- `recent`: the last 10 fills: request id, outcome, time, and `alias`, the record's alias the opened envelope named
  (or its site's host; `""` when it did not open).

### 9.3 States

```
unpaired ──pair──▶ pairing ──approved──▶ paired/idle ◀────────────────────────┐
   ▲                  │ denied / lapsed / cancel                   key_needed │
   └──────────────────┘                                                ▼      │
                                         keyed(req) ──envelope──▶ filling(req) ──report┘
                                           │ cancel / not_after
                                           └──────────────▶ paired/idle
paired ──network error──▶ backoff (1, 2, 4 … 60 s); 429 ──▶ pause (Retry-After, at least 2 s, doubling to 30 s) ──▶ paired
any ──revoked / denied re-pair──▶ revoked (stops; pair again)
memory mode start ──▶ repairing ──approved──▶ paired
```

Several requests may be keyed at once (each with its own key); fills run one at a time per target.

### 9.4 The pull loop

Loop: `poll` with `wait` 25 (the client waits up to 45 s) → handle events in order → poll again. `key_needed`: make
and publish a key (once per request and round; on a network failure retry with the **same** key). A sign-up's
`key_needed` (v1.4, `mode` `signup`) first runs the **pre-check**, once per request and beside the loop, at most two
at once (vault keeps at most two requests open per receiver; poll answers are not signed, so a flood of sign-up events
must not drive the agent's tab: a third waits for vault's next repeat of its event, SR-A I5): a Paseo
target must be one the agent bound with `vault_target` in the last 30 minutes (else `target_gone`/`unbound`); the
target's backend must look at the tab (`backend.Prechecker`; a backend without it refuses every sign-up,
`backend_unavailable`/`no_signup`), with the event's origin and login, within 8 s (§9.6 "Sign-up mode"). A pass makes
the key and publishes it with the mode and the rules (lengths kept within 0–4096, texts within 512 bytes); a refusal
is reported through the report path below (an outcome vault does not take in `keying` goes as
`backend_unavailable` with that outcome as its detail), and no key is ever made for the request. A `mode` it does not
know, a `site` that is not one origin, or a login that is empty, longer than 256 bytes or holds a control character:
nothing is published. `envelope`: open and
fill (§9.5–9.6), then `report`, retried with backoff for 60 s; a repeated `envelope` event repeats the report, never
the fill. `cancel`: destroy the key. A key past its `not_after` is destroyed by a timer.

Calm polling (the hub allows a module's public sub-path 30 calls a minute per address, burst 10):

- Never two polls in flight. After a poll that brought events, the next one starts at least 1 s later.
- vault repeats a request's `envelope` on every poll until its report (§8.5). When every event of an answer is an
  envelope `vaultd` is still filling or reporting, it waits for the fill to end (at most 3 s at a time) instead of
  polling again at once. Polling at once was the cause of the 429s seen live right after a fill: each poll came back
  at once with the same envelope, a few seconds of a Paseo fill spent the burst.
- All of `vaultd`'s calls together (polls, keys, reports, pairing, re-pair, unpair) share one limiter: a burst of 9,
  then one every 2.2 s (27 a minute). A login makes six calls: the poll that brings `key_needed` for round 1, the
  probe key, the poll that brings the cancel of round 1 and `key_needed` for round 2, the key, the poll that brings
  the envelope, the report. The last two tokens are kept for the calls a person waits on once they approved: a poll
  while a key `vaultd` published still waits for its envelope, and a report. Every other call waits until the bucket
  holds more than two, so when logins follow one another the waiting falls before the confirmation, within the 10 s
  vault waits for each key, and a login ends about a second after its approval.
- A 429 holds every call, the reserved ones too, for its `Retry-After`, at least 2 s; the poll loop's own pause
  starts at 2 s and doubles up to 30 s, with up to a quarter more at random.

### 9.5 Opening an envelope

1. Find the key by the envelope's kid; none → report `failed` `envelope_invalid` (detail `no_key`). Keep what the key
   was made for: the `key_needed`'s target and mode (a sign-up's key exists only after its pre-check, §9.4).
2. `confirm.OpenEnvelope(priv, value, hub, "vault", rcv, "vault:"+req)`, with `hub` the pairing's issuer. The HPKE
   info binds hub, module, receiver id, key id and the confirm item id, so an envelope made for another request,
   receiver, hub or key does not open. Destroy the private key immediately after, whatever the result.
3. Check the device signature inside the envelope (H11; `OpenEnvelope` verifies it against `device_pub`). The key
   MUST be the device key pinned at pairing: the phone that approved it (pairing v2, D7). Any other key, and any
   envelope while none is pinned, is refused: `envelope_invalid` with detail `device_changed`, nothing is filled, and
   the status shows `last_error: device_changed` until the next pairing. A new phone or a reset of its keys means
   pairing again; there is no pinning on first use and no way to add or confirm a device by its fingerprint
   (`trust-device` and `forget-device` are gone). Residual (D7): a hub compromised during the pairing could slip its
   own key into the paired answer; the real phone is then refused, visibly, and no password moves without a phone's
   approval of a login.
4. Parse the context (§7.2): `v` is 1; `req` is the request this key was made for; `rcv` is our id; `exp` is in the
   future; `target`'s prefix is a backend we run and the backend accepts its syntax. The target is taken **only** from
   this signed context, never from an event or from vault's text. `mode` (v1.4) is absent (a login) or `signup`;
   any other is `envelope_invalid`/`context`. The mode, too, is taken only from here, and goes to the backend
   (`FillRequest.Mode`). The context is the module's text, which the phone signs without reading it, so the mode
   MUST agree with the phone's own **mint mark** (`confirm.Envelope.Mint`, inside the device signature, set only on
   the envelope of a mint): `signup` with the mark, a login without it, else `envelope_invalid`/`mode` (SR-A M1: a
   lying vault or hub must not get a stored login filled in sign-up mode, in the agent's own tab). Then the context's
   mode and target MUST be the ones the key was made for (step 1): else `envelope_invalid` with detail `mode` or
   `target`, so a login's key never fills in sign-up mode and every sign-up fill had its pre-check of that tab.
5. Take `site` from the envelope's `bound` text fields (C2 binds every text field) and `login`, `password` from its
   `values`; `origin.Parse(site)` → allowed origins. `login` may be absent (C2 leaves empty fields out of a bundle): a
   password-only fill. `password` missing, a NUL byte, or an unparsable site → `envelope_invalid`. A sign-up's
   envelope MUST carry both `login` (at most 256 bytes) and `password`, else `envelope_invalid`/`values`.
6. Call the backend (§9.6) with a deadline of 45 s (vault waits 75 s for the report). Then wipe: overwrite the value
   buffers, drop the references.

Values are handled as `[]byte` from the opened envelope on and overwritten after use. C2's `Envelope.Values` is a
`map[string]string`, so Go strings exist briefly; Go cannot promise that no copy remains in memory (the JSON decoder,
the garbage collector). This is a best effort and THREATS.md says so.

### 9.6 Fill backends

```go
package backend

type Outcome string // §9.7

type Fields struct {
	Login    []byte // may be empty for a password-only form
	Password []byte
}

type FillRequest struct {
	Target   string    // the full target string, e.g. "paseo:ag_123/tab_456"
	Origins  []string  // allowed origins, from the opened bundle (never from vault's text)
	URL      string    // the record's login page (origin.LoginURL of the bound site), "" when it names none
	Fields   Fields    // owned by the caller, wiped by the caller after Fill returns
	Deadline time.Time // at most 45 s ahead (backend.MaxFill)
	Mode     string    // v1.4: "" (a login) or "signup", from the envelope's context; anything else: envelope_invalid/mode
}

type FillResult struct {
	Outcome Outcome
	Detail  string // a short code for logs and the report, never a value, a URL or page text
	Tab     string // done, needs_code, login_sent and captcha only: the backend's own tab the session continues in, "" when none
}

type Backend interface {
	Prefix() string                 // "paseo", "browser"
	ValidTarget(target string) bool // syntax only, no I/O
	Fill(ctx context.Context, req FillRequest) FillResult
}

// v1.4: a backend that can look at a sign-up's tab before the phone is asked (the Paseo backend).
type Prechecker interface {
	Precheck(ctx context.Context, req PrecheckRequest) PrecheckResult // within backend.MaxPrecheck (5 s)
}

type PrecheckRequest struct {
	Target  string
	Origins []string // the request's site's origins
	Login   string   // the login to register (vault's text, the assistant's own); "" skips the login check
}

type PrecheckResult struct {
	Outcome Outcome // "" when the tab passed, else the refusal that ends the request
	Detail  string
	Rules   Rules // only when it passed
}

type Rules struct { // the password fields' constraints, for the generator; zero: none
	MinLength, MaxLength   int
	Pattern, PasswordRules string // page text: at most 512 bytes, no control characters, else ""
}
```

A backend MUST NOT log, store or return a value, and MUST fill only a document whose origin, and whose top-level
page's origin, are in `Origins`, checked inside the page at the moment of filling. A login (`Mode` `""`) MUST NOT fill
a sign-up form and a sign-up MUST NOT fill a login form.

#### The Paseo backend (Mac)

It works through the Paseo daemon's agent MCP endpoint (`/_internal/mcp/agents?callerAgentId=<agentId>` on the
daemon's owner socket since v1.2.1, Streamable HTTP, `browser_*` tools) as the agent the target names, with the method
proven in the spike: a hidden file
input, a `0600` file, `browser_upload`, a page script that fills and sends. No value ever travels in a tool argument;
the page gets them from the file. **It never fills in the agent's own tab** (SR2 C1): it opens a tab of its own for the
fill, which no window of the agent's pages holds a reference to. After a login that went on (`done`, `needs_code`,
`login_sent`) or waits for a person (`captcha`, v1.4) that tab is handed to the agent and the agent's login tab is
closed, because a site that keeps its session in one tab (a bank) loses it when the login happens in one tab and
another is then reloaded, and a challenge can only be solved where it shows.

**The engine and its driver (v1.4).** The steps below, the page functions and the outcomes are the fill engine's, the
public package `fill`, which a browser module runs as well over a browser of its own. The engine works through a
`fill.Driver` of seven operations (list the caller's tabs, open a tab, close a tab, evaluate a function in a tab with
an optional element ref, reload, snapshot, upload bytes into a file input by ref); its package documentation has the
contract (what the engine guarantees, what every driver must). The Paseo backend is the engine over a driver of
Paseo's `browser_*` tools; the owner socket, `callerAgentId`, the workspace checks and the drop file are that
driver's, and its upload writes the engine's ciphertext into the drop file, deleted when the engine says the page has
read it (`fill.Releaser`).

**Authentication (v1.2.1).** Up to Paseo 0.20.3 any local process could call `/mcp/agents` with `?callerAgentId=`
alone and act as that agent; Paseo 0.21 took an owner caller there by the daemon's local credential (v1.1.2 to
v1.2.0 sent it). Paseo 0.22 moved the endpoint to `/_internal/mcp/agents` (the old path answers `404`) and fails closed:
a caller is an agent by the capability token Paseo injects into that agent (a token that names another agent than
`callerAgentId` is `403`), or the owner on the daemon's **owner socket** without an Authorization header, or the owner
by the daemon password; anything else, a bearer Paseo does not know included, is `401 {"error":"Unauthorized"}`. An
owner caller still names the agent with `?callerAgentId=`; an agent Paseo does not know is a tool error of text only
("Parent agent … not found"). `vaultd` (`--paseo-home`, §9.2):

- finds the owner socket as Paseo does (`resolveUnixOwnerSocketPath`): the file `owner-<the first 16 hex digits of
  the SHA-256 of Paseo's home>.sock` in `$XDG_RUNTIME_DIR/paseo` when that is an absolute path, else in
  `<tmp>/paseo-<uid>` (`<tmp>` as Node's `os.tmpdir()`: `$TMPDIR`, `$TMP`, `$TEMP`, else `/tmp`); a path over 103 bytes
  (the macOS limit of a socket path) moves to `/tmp/paseo-<uid>`. The Paseo plugin hands `vaultd` `TMPDIR` and
  `XDG_RUNTIME_DIR` as Paseo has them;
- checks it **before each fill and again before every connection** it opens, as Paseo makes it: `lstat` of the
  directory and of the socket, a directory (not a link) owned by the user with no group or other permission bits, and
  a socket (not a link) owned by the user with none either (Paseo makes them `0700` and `0600` and refuses to start
  otherwise). Only a process of the user can have put such a socket there, so the drop file and the page functions
  that hold its key reach the user's own Paseo (THREATS 4.19 has what is left: a socket directory under a parent
  another account may write without the sticky bit). No socket (Paseo not running) or a failed check ends the fill
  `backend_unavailable` with detail **`paseo_socket`** (before any call, or at the call whose connection it refused;
  `last_error` `paseo_unavailable`); the check's name is logged, never the path;
- sends **no Authorization header** and reads no credential. Calls dial the socket path; an idle connection a
  restarted Paseo left dead is dialed again (a request written on none of it is retried). An agent Paseo does not
  know (closed or archived: a tool error of text only on `browser_list_tabs`) ends `target_gone`/`list_tabs`.

HTTP `401`, `403`, `404` (v1.2.1: the agent endpoint turned off, or not where this `vaultd` looks for it) or `429`
(Paseo's limiter after too many failed password attempts, "Too many authentication attempts") from Paseo is a refusal,
an error of its own kind. **After a refusal the fill sends no other request**: every later call of that fill, the clear
and the close included, fails the same way at once. A fill in which Paseo refused a call before any value could
reach the page (before the drop file was uploaded) ends `backend_unavailable` with detail **`paseo_auth`**, whatever
the step; a refused upload too. After the upload a refused call ends as its step makes Paseo's failures end
(`backend_unavailable`/`paseo_auth` where a failed call is `backend_unavailable`, a `timeout` where the page may have
sent a value, or the watch's last reading), and nothing is handed over while the clear cannot run. `last_error` then
says `paseo_auth` (§9.2).

It fills like a password manager fills a field the person picked (v1.1.1): a real bank's login field (a React 16
controlled input) ignored a bare value plus `input`/`change` and reset itself, because the page computes its new value
from a record it writes on keydown, click or paste (or on an `input` of type `insertReplacementText`, the browser's
autofill). It then watches the page from outside after every round and reports only what it saw: `done` only when a
password went out.

Target: `paseo:<agentId>/<browserId>` (`^paseo:([A-Za-z0-9._:-]{1,96})/([A-Za-z0-9._:-]{1,96})$`). Before the backend
runs, `vaultd` checks that the agent made this target with the plugin's `vault_target` in the last 30 minutes (control
op `target`, §9.2); otherwise `target_gone`, detail `unbound` (SR2 L6). The page code is five small functions embedded
from `fill/js/` (`open`, `arm`, `read`, `probe`, `clear`) and the shared word lists
`words.json` (v1.1.4): one JSON object whose values but `_source` are regex sources the page compiles with the flags
`iu` (`triggerText`, `triggerAttr`, `stop`, `loginField`, `searchField`; the English and other western patterns adapted
from DuckDuckGo's autofill, Apache-2.0). `vaultd` reads them once and passes them unchanged as `w` in the constants of
`open.js` and `arm.js`. Steps:

1. **Resolve.** `browser_list_tabs` as `callerAgentId=<agentId>`: the `browserId` MUST be among the agent's tabs and in
   the workspace Paseo reports for that caller (else `target_gone`); its URL's origin MUST be in `Origins` (else
   `wrong_site`, detail `tab_origin`). The agent's workspace directory comes from the same answer, never from the
   target or from vault; it must be an existing directory of this user.
2. **vaultd's tab.** `browser_new_tab` as the agent, at the record's login page when its site text names one with a
   path (`origin.LoginURL`: the first part, e.g. `https://bank.example/login`), else at the agent tab's URL. A tab
   created by automation has no `opener`; no script of the agent's pages ever ran in it and none can reach it (a popup
   the agent opened keeps `opener` across a reload of the agent's own tab, which is why earlier versions' "fresh page"
   did not drop such traps). A new tab answered with the agent's own id, in another workspace, or refused
   (`browser_host_ambiguous` when several browser hosts are connected, `browser_denied`) is `backend_unavailable`,
   detail `new_tab`: there is no fallback to the agent's tab. Wait for the tab on an allowed origin (a snapshot every
   500 ms, at most 10 s, `PageWait`; a tab on none of them when it passed is `wrong_site`, detail `page_origin`): it
   goes on at once when the snapshot shows a text box, else once the page has been on an allowed origin for 3 s
   (`PageGrace`, v1.1.5; counted from the first of the consecutive snapshots on one, a snapshot off the origins starts
   it again), because Paseo's snapshot leaves out a field with opacity 0 and cuts a long page after about 1500 nodes,
   while the login opener and `arm.js` look at the page itself. A snapshot that fails is taken again (v1.4: a browser
   that answers before the new tab has a document), as one off the origins; a gone tab, a refusal, the deadline, or a
   failure once the 10 s passed end the fill with that failure (`target_gone` or `backend_unavailable`, detail
   `snapshot`). Then wait for the page to be loaded (`probe.js` says
   the top document's `readyState` is `complete`; at most 10 s more, and it goes on without), then 500 ms of quiet: a
   page still hydrating may reset a field filled too early. Every later step works in this tab.

   **The login opener (v1.1.4), before round 1 only.** Some sites log in through a pop-up: the login fields are not in
   the page until a click on a control ("Log in", "Zaloguj się"…), and in `vaultd`'s new tab the pop-up is closed.
   `vaultd` evaluates `open.js` (opening phrase `vaultd's login opener`; constants: the allowed origins `o`, the word
   lists `w`, and `c`, may it click), which never handles a value and answers one word:
   - with `c: false`: `wrong_site` (the top page is not on an allowed origin → `wrong_site`, detail `page_origin`),
     `ready` (a visible fillable password field, or the field rule below finds a login field: go on), or `closed`;
   - after `closed`, once per fill and never again, with `c: true`: it looks among the visible links, buttons and
     `div`/`span`/`li` elements for those whose own label (text, `aria-label`, `title`, `value`; at most 40 characters)
     matches `triggerText` or whose code attributes (`id`, `class`, `name`, `data-*`, `aria-controls`, a link's path
     and query) match `triggerAttr`, and which match `stop` in neither (log out, sign up, forgotten password, social
     and passkey logins); a link to another origin is never one, nor (v1.1.6) an element holding an `iframe` (the
     wrapper of an embedded sign-in widget). Candidates that contain one another are one group.
     **Exactly one group**: it clicks its innermost element with pointer events (`clicked`); none: `none` →
     `no_login_form`, detail `no_trigger`; several: `many` → `no_login_form`, detail `many_triggers` (nothing clicked).
     Since v1.1.5 `vaultd` ends with `no_trigger` or `many_triggers` only after the polls below found no login field
     either (a slow page may draw its form late; nothing is clicked meanwhile); a field that shows goes on to round 1.
   - After `clicked` `vaultd` logs at INFO `opened the login pop-up` (no label, no value); after `clicked`, `none` or
     `many` it evaluates `open.js` with `c: false` every 250 ms for at most 6 s (`OpenWait`) until `ready`; an
     evaluation that fails meanwhile (a login link that navigates) is no reading; a page that leaves the allowed origins
     is `wrong_site`/`page_origin`; never ready is `no_login_form`, detail `trigger_no_form` (`no_trigger` or
     `many_triggers` when nothing was clicked; or `backend_unavailable`, detail `opener`, when Paseo stopped answering
     every poll). After `ready` it waits a random 300–700 ms (`crypto/rand`), then round 1 starts.

   No file is written or uploaded and no value exists in the page while the opener runs. An answer `vaultd` does not
   know, or an evaluation that fails with a page error at the first call, leaves the decision to round 1 (as before
   v1.1.4). Paseo's own failures end as at the other steps, with detail `opener`. Since v1.1.5 the opener runs whether
   or not the snapshot shows a text field (before, a pop-up page needed one, its search box say, for the snapshot wait
   above, and a page without one ended `no_textbox`).

   **The field rule (v1.1.4, the same in `open.js` and `arm.js`).** A *search field* is a visible text-like input of
   `type=search`, or with `role=search`, or inside an element with `role=search` or a form whose own attributes match
   `searchField`, or whose name, id, placeholder or `aria-label` matches `searchField`. A search field is never a login
   field and is never filled. The login field, among visible, enabled, writable, text-like fields that are not search
   fields: `autocomplete~=username`, else `type=email`; with a visible password field, the last such field before it
   in the same form; without one, a field whose name, id, placeholder, `aria-label` or label text matches `loginField`
   (or `autocomplete` `email`/`tel`, or `type=tel`), else the only such field of a form with a visible submit control
   (a one-field step such as a bank's customer number); else none.
   *Visible* (v1.1.6, also for `probe.js`): a computed style that shows it, a client rect, and no ancestor below the
   body whose overflow is not `visible` with a box clipped to nothing (width or height under 1 px: a later step's
   password field kept in the DOM inside a collapsed wrapper). **Same-origin frames (v1.1.6):** the opener and `arm.js`
   without a `ref` run the rule on the top document, and when it finds no field there, on the first same-origin frame
   document where it does (tree order, depth ≤ 3, both origins allowed; a frame of another origin is never entered, nor
   the frames inside it); nothing found → the top document.
3. **Find the fields.** `browser_snapshot` is used only to find element refs (the first text boxes; a file input has role
   `textbox` too). Snapshot lines are parsed strictly (`- <role> "<json name>" [… ref=@eN]`), so page text cannot pose
   as an element. None (a field with opacity 0, fields past the snapshot's cut): since v1.1.5 `arm.js` is evaluated
   once without a `ref` and works on the top document, where it finds the fields itself (before, `no_login_form`,
   detail `no_textbox`). With text boxes, `arm.js` gets at most the first 3 refs in turn; since v1.1.6, when none arms
   (each answers `no_fields` or fails without ending the fill), it is evaluated once more without a `ref` (a search box
   at the top, the login form in a same-origin frame that the snapshot does not show) before the round ends
   `no_login_form`/`no_fields`. `wrong_site`, `tampered` and `signup` end the round at once; never more than one call without a
   `ref` per round.
4. **Arm.** `browser_evaluate` with `ref` = that field (or without one, step 3) and the function `arm.js` into which
   `vaultd` writes the allowed origins, a fresh 256-bit AES-GCM key (base64), the round (`1` or `2`), a random slot
   name, a random label `vault-drop-<hex>` (so a page cannot plant a decoy input) and a random mark attribute
   `data-vd-<hex>` (one per fill). The function, in the field's document (without a `ref`, the form document of the
   field rule's frame search, step 2): checks
   `document.location.origin` and `top.location.origin` (refuses when the top is unreadable) against the origins →
   else returns `wrong_site`; takes the builtins it will use
   (`crypto.subtle.importKey`/`decrypt`, `JSON.parse`, `TextDecoder`, `atob`, `URL`, `Event`, `KeyboardEvent`,
   `InputEvent`, `FocusEvent`, `dispatchEvent`, `addEventListener`, `setTimeout`, the input value setter and getter,
   the form and button `action`/`method` getters, `requestSubmit`, `click`, `focus`, `blur`, `removeAttribute`,
   `getAttributeNames`, and since v1.4 EF4 `Date.now`, the clock of the round's deadline) before any value exists. Since v1.1.8 "native" is judged by the
   `Function.prototype.toString` of a **pristine realm**: a hidden `about:blank` iframe it creates in the form
   document in the same task, used only when it is a real, fresh child, proven without calling a function of the page
   (v1.4, EF5): its window is the one child of the form window at an index that was not there before the frame was
   added (the page's `contentWindow` getter is never called: a consent manager wraps it to put its own wrappers into
   every new realm), its `frameElement` the element just made, its `parent` the form window, its `Function` not the
   form window's, its document an empty `about:blank` without frames; the frame's own `Reflect.apply` then makes every
   call of the judgement. The page's builtins the frame was made through (`createElement` and `appendChild`, or the
   others below; `Reflect.apply` and `getOwnPropertyDescriptor`) must be native by its judge, as in v1.4.0: a function
   of the page there refuses the frame, a `Proxy` or a bound function (native code without a name) does not (EF4 asked
   them to print the same text as the frame's own, which refused a page with a `Proxy` there and an ordinary timer
   wrapper that v1.4.0 filled, R1's R-b). When the page's `Reflect.apply` or `getOwnPropertyDescriptor` prints
   another text than the frame's own, every later call and lookup goes through the frame's, and the frame stays. The
   frame is marked with its own `setAttribute` (v1.4) with the attribute `<mark>-p`. When the page wrapped
   `createElement` or `appendChild` (v1.4, EF4: a consent manager that blocks scripts and frames until consent wraps
   the ways to make and add elements it knows of, and its `dispatchEvent` and listener wrappers then refused the whole
   page, the bench's F19), that frame is removed and a second one is parsed into place as the root's last child with
   `insertAdjacentHTML` (`<iframe hidden style="display:none !important">`), which counts on the same terms,
   `insertAdjacentHTML` and the `lastElementChild` getter in place of the first two (a page that enforces Trusted
   Types refuses the string: no realm); when that is wrapped too (EF5: a consent manager that wraps every way to add
   a node it knows of, the parser's included), a third frame made with `createElement` is surrounded by a range
   collapsed at the end of the root (`createRange`, `selectNodeContents`, `collapse`, `surroundContents` in place
   of `appendChild`); else the page's own `toString` judges, as before. A builtin that is not native, or
   (with a pristine realm) whose text differs from its pristine counterpart's (a wrapper, a `Proxy`, a bound
   function), is taken from the pristine realm and called on the page's objects; since v1.4 that includes the value
   path (`Reflect.apply`, `getOwnPropertyDescriptor`, `getPrototypeOf`, `hasOwnProperty`, `importKey`/`decrypt`,
   `JSON.parse`, `TextDecoder` and `decode`, `atob`, `charCodeAt`, `Uint8Array`, `InputEvent`, `dispatchEvent`, the
   value setter and getter, `DataTransfer` and `setData`; and in sign-up mode `RegExp` and `exec`), which was refused
   until then (`URL` with its `origin` getter as a pair; a pristine `setTimeout` runs on the form window, SR-C L3: a
   removed frame's window never fires its timers, and when the page removes the frame while anything of it serves
   (an iframe blocker), the change handler stops at its next check of the deadline, empties what it filled and records
   `error`, detail `page_builtins`: `backend_unavailable`, nothing sent). It
   refuses with `tampered` (`backend_unavailable`, detail `page_builtins`) when one of them is not native and no
   pristine realm can stand in: without a trusted pristine realm, any one (as before v1.1.8; but a replaced
   `Date.now` gives way to the page's `performance.now` when that is native, one clock for the round's deadline and
   every check of it, v1.4 EF5, R1's R-a); with one, `HTMLButtonElement` (an `instanceof` test). The optional ones
   (`ClipboardEvent`, `DataTransfer`, `setData`,
   `getRandomValues`) never refuse: without a pristine one the paste event is left out, a fixed pause used.
   **The awaits (v1.4, EF1b).** The page's global `Promise` and its promises' `then` are not taken and never used
   (until EF1b they had to be native: a zone.js page, which every Angular app is, replaces the one and patches the
   other, and was refused whole). An `await` of a promise of the function's own realm whose prototype's `constructor`
   is that realm's intrinsic `Promise` never looks up `then`, so the fill's pauses are promises of the intrinsic
   `Promise` (on the timer chosen above: zone.js's wrapped `setTimeout` is replaced by the pristine one, its wrapped
   listeners likewise), the key and the plain text come from the function realm's `crypto.subtle` (also when the
   form is in a frame), and right before each of the two is awaited the page function checks the promise in hand:
   no own `constructor` or `then`, and of the function's realm with the intrinsic still its prototype's
   `constructor` as a data property, or of another realm with that realm's native `constructor` and `then` as data
   properties; else the slot says `error`, detail `page_builtins`, before the key or the plain text passed an
   `await`. It refuses `tampered` when the intrinsic's prototype's `constructor`, read at the arm, is not native, not
   a data property, not owning that prototype or (with a pristine realm) printing another text than the pristine
   `Promise` (a `Proxy`, a bound function), and, without a pristine realm, when that prototype's `then` is not native.
   When nothing was taken from it, the frame is removed at once; else it stays until `clear.js` removes it. Then it adds an off-screen file input (a 2 px box, opacity 1: elements with opacity 0 or no box get
   no ref in Paseo's snapshots) with that label, as the first child of the body (v1.1.5: Paseo's snapshot is cut after
   about 1500 nodes, so an input appended at the end of a long page would get no ref), always the TOP document's body
   (v1.1.6: Paseo's snapshot shows no element inside an iframe); registers a one-shot `change`
   handler. Since v1.1.8, before that, it answers `signup` (`no_login_form`, detail `signup`; nothing is added or
   filled) when the form document shows a sign-up or password-change form: a visible password field with autocomplete
   `new-password` whose form (without one, the document) also shows a field with autocomplete `given-name`,
   `family-name` or `name`, or another password field (`new-password` alone does not count: some login forms set it to
   keep autofill away); and since v1.4 (SR-A L6) when the group of the password field it would fill passes the
   sign-up rule of "Sign-up mode" below on **positive evidence**: its submit control reads as a sign-up and no
   control as a log-in, or, unless every submit control reads as a log-in, a heading or the page's path that reads as
   a sign-up, or, in round 1 only (v1.4, EF5, R1's R-c: a bank's password step that sets `new-password` beside a
   "Next" button follows a login step the site took), a `new-password` field without a log-in sign (v1.4, EF1: no
   heading that reads as a log-in,
   `triggerText`, and no shown link or control of the group that reads as a forgotten password, `forgotPassword`:
   forgot password, nie pamiętasz hasła, забыли пароль…) (a one-field registration form: an e-mail and one new
   password). A new/repeat pair alone is no such evidence, and a login form that sets `new-password` beside a log-in
   button, a log-in heading or a forgotten-password link still fills. An unknown login sent in round 1 can bring a sign-up form up for round 2. The same check runs
   again in the handler before any field is filled (slot `no_submit`, detail `signup`). Otherwise it returns **the
   round's type**:
   `armed_password` when a password field it can fill (visible, enabled, not read-only) is shown at that moment (a
   password round: it fills the password, and the login too in round 1 or when the login field is empty), else `armed`
   (a login-only round). `vaultd` takes the round's type from this answer only, never from a reading of the page or
   from the slot (step 7); round 2 answered `armed` (the page asked for a password but shows no field a fill can take)
   ends `no_login_form`, detail `no_fields`, before any upload, so the login never goes out twice. In the page's
   main world (the only one Paseo's tools reach) a script that ran before can still hide a replacement from that check;
   THREATS 4.2 says what that leaves.
5. **Hand over.** `browser_snapshot` → the ref of the input labelled with the random label. Write the file
   `<workspace>/.vaultd-drop/<16 random bytes hex>.json` (directory `0700` holding a `.gitignore` with `*`; file opened
   `O_CREAT|O_EXCL`, `0600`) with `{"iv": base64, "ct": base64}`: AES-256-GCM of `{"u": login, "p": password}` under
   the round's key. **The file of a login-only round carries the login only** (`p` is the empty string), so a
   login-only page, its scripts and any hook in it never receive the password; the plaintext buffer is overwritten
   once the file is written. `browser_upload` it; the page reports that it has read it and the file is deleted at once (at most
   3 s), in a `finally` either way. The file alone is useless (no key); the key alone (in the function text that passed
   through Paseo) is useless (no file).
6. **In the page** (the `change` handler): reads and removes the input; checks the origins again; decrypts with the
   builtins it took; **gives every field it fills an `aria-label` (`Login`, `Password`) and the mark attribute first**,
   because Paseo's snapshots name an input without a label, placeholder or title by its value (THREATS 4.2); picks the
   fields: password = the first visible, enabled `input[type=password]`; login by the field rule of step 2: never a
   search field; `autocomplete~=username`, else `type=email`, else the visible text input before the password field
   in the same form, and in a password-less first step a field named like a login, else the only text field of a
   form that can be sent. The handler keeps to the round's type of step 4: a login-only round
   fills the login and never a password field (one that appeared meanwhile is left alone, and its file holds no
   password anyway); a password round with no password field at fill time records `no_fields`.
   **The fill of one field** (the login, then the password; the same for both) is what 1Password and Bitwarden do for
   an autofill the person picked: `click()` on the field and `focus()` (when the field did not become the active
   element, a background document, it dispatches `focus` and `focusin` on it); `keydown`, `keypress`, `keyup` with no
   `key`, `code`, `keyCode` or `charCode` (no character of a value ever goes into an event); the whole value at once
   through the prototype's native setter; `keydown`, `keypress`, `keyup` again (when a handler changed the value it is
   set again through the setter); an `InputEvent('input')` of type `insertReplacementText` without `data`, then
   `change`; `blur()` (and synthetic `blur`/`focusout` when the focus was synthetic). **The value check:** about 150 ms
   after the last field (so the page re-renders) every filled field must read non-empty through the native getter (a
   value the page reformatted counts); else it empties them and records `not_accepted` with detail `value_reset`, and
   nothing is sent. Since v1.4 EF6 (bench F27) a password field must also hold a value of the length it was filled
   with (a script that cut or changed it would have the site keep another password; lengths and emptiness only, no
   value is read out of a field), and a field that fails the check, when every filled field is still in the document
   and visible, gets its value once more, the same fill, and the check runs again after the same gap (a framework that
   mounted late or re-rendered from its own state); one such refill per round, and the check after the wait for a
   disabled control below counts against the same one; still failing → `not_accepted`, `value_reset`, nothing sent.
   **The submit control** of the password field (else of the login field): in its form, a visible
   `button[type=submit]`, `input[type=submit]`, `input[type=image]` or `button` without a type; else, in a form without
   one, its single visible `button`, `input[type=button]` or `[role=button]`; a form with no candidate of its own for
   either: the same among the controls its `form` attribute ties to it from outside (v1.4, EF4: a forum's "Log In"
   `type=button` beside its form, whose script logs in; `requestSubmit()` sent the form natively to an address that
   only leads home, not logged in, and the watch read `done` for a right and a wrong password alike, the bench's F20);
   in the first rule a submit control inside a `label` (a consent box's "More..." button without a type) counts only
   when no other one does (v1.4, EF6, bench F27: the fill pressed it and nothing was sent); in a sign-up's round, for
   a new password, a form with neither is sent by the one control outside it that reads as a sign-up (EF2, F12),
   never by a control beside it that reads as nothing (SR-D M1: by position alone that may be a panel's close button
   or "Pay now", and its click by-passes the browser's validation and the GET check);
   else `requestSubmit()` on the form; with
   no form, the nearest ancestor's submit control (all 5 levels are searched for one first), else its single visible
   button. In the last two rules a control inside the field's own wrapper (its parent element, when that is not the
   form or the body and holds no other shown input) or inside a `label` holding it, one with `aria-pressed`, or one whose `aria-controls` names the field never counts (a show-password
   toggle; SR4 M1), and a form whose only button is such a control is sent with `requestSubmit()`. In the "single
   visible button" rules a button whose own text or `aria-label` matches `stop` (a passkey login, sign up) is not
   counted (v1.1.6), so "Continue" next to "Sign in with Passkey" is the single button; nor, since v1.4 EF3, one whose
   label (text, `aria-label`, `title`, `value`) matches `signupStop` (show, hide, back, cancel...: a show-password
   button the page put beside its field's wrapper made a form with a `type=button` "Log In" go out by
   `requestSubmit()`, a GET the page never handles, refused `form_method`). Clicking a
   `type=button` (inside a form or not) hands the submission to the page's own script: where it sends the values cannot
   be checked (a page that calls the native `form.submit()` of a GET form puts them in the URL; step 9's URL check
   catches that before a hand-over). It waits until the control is enabled (not `disabled`, `aria-disabled` not
   `"true"`), every 100 ms for up to 2 s, and finds the control again when the one it found is no longer in the
   document; still disabled → it empties the fields and records `not_accepted` with detail `button_disabled`, nothing
   sent. A form whose constraint validation fails (and neither the form has `noValidate` nor the control
   `formNoValidate`) is not clicked: `not_accepted`, detail `form_invalid`. With nothing to click it empties what it
   set and records `no_submit`. No synthetic Enter: browsers do not submit on untrusted key events.
   **Before sending a form** it checks where it goes: the submit button's `formaction` (and `formmethod`) when it sets
   one, else the form's own `action`, read through the prototypes' getters (a field named `action` cannot stand in);
   not on the origins → it empties what it set and records `wrong_site` with detail `form_action`. It then adds a
   one-shot `submit` listener on the window (it runs after the page's own handlers), stores the top page's
   `location.href` under the mark's name on the top window (the probe's `mv`, step 8) and (v1.4, EF6) beside it, page
   structure only: `<mark>-n`, how many fields the round filled; `<mark>-f`, the filled login field's `id`, `name`,
   `type` and `autocomplete` (kept from the round that filled it); `<mark>-q`, `false`, which a `PerformanceObserver`
   of the form window and of the top window turns `true` once any resource entry arrives (a request of the page
   completed; a full timeline buffer does not hold such entries back), and which is `true` at once when the page's
   `PerformanceObserver` is not native or observing fails, and after a native submission (the probe's `nq`, `st` and
   `ls`, step 8); and (EF7, bench F34) `<mark>-j`, how many frames of a challenge provider the documents hold (by
   their address), and `<mark>-k`, `false` until the same observers see a request to a challenge provider complete
   (the probe's `ck`). It then records `submitted` and clicks
   the control (or calls `requestSubmit`). Right after the click, in the same task: when a filled password field is no
   longer `type=password` the click hit a visibility toggle (a submission never changes the type): it empties the
   fields and records `not_accepted`, detail `wrong_control`. It strips the fields' `value` and `data-*` copies at once
   (they are never submitted), and when a native submission went through (not prevented, allowed origin, POST) it
   empties the filled fields too (the browser built the entry list before the click returned), without events (v1.4,
   EF2: the page stays until the next one commits, and its validators, armed by the submit, would take an `input` on
   an emptied field for the person's and mark it invalid; a receiver whose probe reads that waiting document, as
   Camoufox's does, would read it as `err`). When the page does not take the submission over itself (`preventDefault`,
   an SPA that posts with `fetch`), the listener checks again at that moment and stops it (`preventDefault`, values
   emptied) unless it goes to an allowed origin **by POST** (`wrong_site`/`form_action`, or `no_login_form` with detail
   `form_method` for a GET, which would put the password in the URL). It records its result (a state word, the flags
   `l` and `p` for what it filled, and a detail code) in the random slot (kept in `sessionStorage`, so it survives a
   navigation of the same origin) and drops its references. Before sending it adds a one-shot `pagehide` listener that
   empties every field it filled (and every field carrying the mark) when the document is hidden: a classic login
   leaves the login document, which the browser may keep in its back-forward cache with the values in its fields, and
   the agent could go back to it in the tab it is handed (SR3 M1). The form's data went out with the submission before
   that. Every emptying (here, at `pagehide` and in `clear.js`) also strips copies of a value: the field's `value`
   attribute (React mirrors a controlled input's value there) and its `data-*` attributes but the mark (input-mask
   helpers keep the previous value there), and sets `''` once more without events when the page put a value back.
   **The round's deadline** (v1.4, EF4). The constants carry `t`, the round's time in ms (step 7), which the function
   counts from its arm by `Date.now` (taken and judged with the other builtins); `clear.js` (step 9) sets the cancel
   mark, the property `<mark>-c` of the top window, read as an own data property. Before it decrypts, before it fills
   each field (and once more right before the value goes in through the setter) and right before it sends (from there
   to the click nothing awaits), the handler checks both; when the deadline has passed or the mark is set it empties
   what it filled, records `late` (detail `deadline` or `cancelled`, the flags `l` and `p`) and stops: no value and no
   submission reach the page after `vaultd` stopped waiting for the round (a page whose own work held the main thread,
   or another heavy tab of the site in the same process, delayed the function past `vaultd`'s wait, and it filled and
   sent after `vaultd` had reported and cleared, the bench's F18 on Camoufox). A clock that fails, or gives no number,
   counts as passed.
7. **Read the result** with `browser_evaluate` (`read.js`), polling every 250 ms until the round's deadline has passed
   (v1.4, EF4: `t` = `UploadWait` + `ResultWait`, 3 + 5 s, cut to end 0.5 s before the fill's deadline, counted from the
   arm answer, which comes after the page function's own start, plus 0.5 s for a coarse page clock; until EF4 5 s
   after the hand-over) (the page function may take about 2.5 s: the value check and a disabled control): `late` →
   `timeout`, detail `page_late` (the page function stopped before sending); `submitted` → the watch; `not_accepted` →
   `not_accepted` with the slot's detail (`value_reset`, `button_disabled`, `wrong_control`, `form_invalid`);
   `no_submit`, `wrong_site`, `no_fields`, `error` → their outcomes (§9.7); no slot any more (the page left the
   origin's session) → sent. Whether a password went out is the round's type from the arm answer (step 4) in every
   case; the slot's flags `l` and `p` are not read.
8. **The watch.** `probe.js` reads the page from outside, booleans only, in the page and its same-origin frames,
   because snapshots do not show input types: `o` (the top origin is allowed), `pw` (a visible password field), `otp`
   (a one-time-code field: `autocomplete=one-time-code`, or a single short numeric input, or since v1.1.7 a row of 4–8
   digit boxes — an element, a box's parent or grandparent, whose visible inputs are all `tel`/`number`/numeric/
   `maxlength=1` — even without `maxlength`; a field `vaultd` filled never counts, so a numeric customer number is not
   a code field), `lg` (a visible marked input that is not a password
   field: the login `vaultd` filled is still shown, or a password field a toggle turned into text), `err` (a visible
   marked input with `aria-invalid="true"`, or since v1.4 EF3 the class `is-invalid` that Bootstrap-style forms set),
   `fe` (v1.4, EF2: a visible text-like input, `text`, `email`, `tel`, `number` or no type and not inside
   `role=search`, that `vaultd` did not fill, marked invalid as for `err`: after a login step, the step shown again on
   a new page with its own login field marked, "couldn't find that username"; after a sign-up, a field of the agent's
   part the site refused, "username is not available"),
   `kept` (a marked input is still in a document, visible or not), `rs` (the
   top document's `readyState` is `complete`), `mv` (the top page moved since the submission: the property step 6
   stored is missing, a new document, or differs from `location.href`, a navigation or an SPA route change; false
   without a mark), `cap` (v1.4: a challenge shows, the site wants a person before it goes on: a visible frame, at
   least 40 by 20 pixels and not parked above or left of the page, whose address is a challenge provider's,
   reCAPTCHA's `/recaptcha/` on `www.google.com`, `www.recaptcha.net` or `recaptcha.google.com` but its invisible
   anchor (`size=invisible`, the badge), `challenges.cloudflare.com`, `hcaptcha.com`, `arkoselabs.com`,
   `funcaptcha.com`, nothing inside `.grecaptcha-badge`; or a challenge's hidden response field, whose name or id
   reads `captcha`, `turnstile` or is `fc-token`, in a visible parent of that size that holds no text and no visible
   control, the box of a frame the provider draws in a closed shadow root; or a visible `aria-busy="true"` element
   holding such a frame or field, shown or not: "verifying your request"; only an unsolved one counts (v1.4, EF3): a
   response field that holds the provider's token is solved, and so is a frame whose widget, the nearest of its 4
   ancestors below the body that holds a response field, holds a solved one; page structure only, and of a response
   field only whether it is empty; or, v1.4 EF5, the site's message that its challenge refused the send: a shown
   element marked as an error message, `role="alert"`, `aria-live="assertive"` or a class or id that reads `error`,
   `danger`, `invalid` or `validation`, that holds no link, control or frame and whose text, at most 300
   characters, names one as a whole word (`captcha`, `recaptcha`, `hcaptcha`, `капча` and its forms, `robot`,
   `robotem`, `Roboter` (SR-D I3), `robots`, `робот`, `роботом`; SR-C L4: never "технічні роботи" or "roboty serwisowe", works, a
   maintenance banner): "There was an error validating recaptcha" beside a
   form that only an invisible challenge guards, the bench's F24; a sign-up then ends `signup_unclear`, detail
   `captcha`, no longer `asked_again`); in a sign-up's watch
   only (it gets the word lists there since v1.4 EF2, in every watch since EF6), `li` (every visible password field is one `vaultd` did not fill,
   in the site's login form: alone in its form, else its container, not `new-password`, and the group's submit
   controls all read as a log-in, or, none of them reading as a sign-up, the field is `current-password` with an id
   and name that do not read as a sign-up, a link or control of the group reads as a forgotten password, or its
   heading as a log-in), `nx` (no password field is visible and a further sign-up step is: a visible, writable,
   unmarked text-like field that is no e-mail or search field, or a select, in a form, else a container, whose submit
   controls, else controls, or heading read as a sign-up, and none of whose controls reads as a log-in; or, v1.4 EF4,
   such a text-like field left empty in a group none of whose controls reads as a log-in and whose every shown submit
   control is disabled, `disabled` or `aria-disabled="true"`, until the person completes it: a username and an age
   confirmation before "Get started", in words that say no sign-up, the bench's F21) and `ac`
   (v1.4, EF3: the new account's page: a password field is visible, every visible one is unmarked and in a password
   change form, its form, else its container, showing two or more password fields, one of them current by its
   `autocomplete` or the words a person reads, or a heading or submit control reading as a password change; and a
   log-out control, a link or control whose label, or a link whose path, reads as a log-out (`logout` of
   `words.json`), is in a document, shown or in a closed menu), and `rz` (v1.4, EF6, bench F28: the form reset: a
   password field is visible, every visible one empty and in no login or password change form, as `li` and `ac` read
   them, every visible, enabled text-like field of their groups (at least one) empty too, the e-mail the agent typed
   included, nothing marked invalid, no challenge, no error message as `st` reads one), and `bd` (v1.4, EF7, bench
   F36: a bare answer, not a page: the top document's `contentType` is not `text/html` or `application/xhtml+xml`,
   a JSON or text answer the browser shows as such, Chromium and Camoufox alike, or its body holds nothing but that
   raw text, `pre` elements and empty ones, or a lone text that reads as JSON, with no link, control, image or
   frame). In every watch since EF6,
   where it gets the word lists too (a login's with `l: true`), from what step 6 stored: `nq` (no request of the page
   completed since the send: `<mark>-q` is still `false`; false when nothing was stored, or the observers could not
   count), `st` (the send changed nothing the probe sees: as many marked fields as `<mark>-n` says, every one shown,
   enabled, holding a value and not marked invalid; not `fe`, not `cap`, and no error message: a shown element marked
   as one, as `cap`'s message rule reads them, with a text of at most 300 characters); and in a login's watch `ls`
   (the site's login step again, bench F25: no password field is visible, no log-out control is in the page, and a
   visible, writable, empty text-like field is the marked login field or has the `id`, `name`, `type` and
   `autocomplete` stored in `<mark>-f`, when those name it by more than its type), `lo` (logged out, bench F20's
   class: no password field is visible, a shown link or control reads as a log-in and not as a sign-up or a stop word,
   and no log-out control is in the page), `ck` (EF7, bench F34: a challenge came up after the send: `<mark>-k` is
   `true`, or the documents hold more challenge provider frames than `<mark>-j`) and `em` (EF7, SR-D L1: the site's
   error message: a shown element marked as one, as `cap`'s message rule reads them, with a box of some size and a text
   of at most 300 characters that names no challenge); and in every watch `es` (EF8, bench F33: a new document since
   the send, the property step 6 stored missing, that came with an HTTP error status, its navigation's
   `responseStatus` 400 or more, which Chromium and Firefox expose: an interim answer such as a 429 rate limit's
   challenge page that posts the form again once it passes; SR-D L1: never the stamped document's own status, which
   predates the send, a single-page app served with a 404). After every round,
   with `afterPassword` = the round's type from the arm answer (step 4): the watch
   starts 1 s after the round and probes every 500 ms for at most 15 s, cut 3 s before the fill's deadline (so the
   clear, the hand-over and the report still fit). A failed probe gives no reading; a reading with `rs` false is kept
   but never decides early. It decides **early** once two readings in a row agree on everything but `rs` and the last
   has `rs`:

   | round | reading (in this order) | outcome |
   |---|---|---|
   | login only | `!o` | `wrong_site`, `next_step_origin` |
   | login only | `pw` | round 2 (steps 3–8, a new key, file and slot) |
   | login only | `otp` | `needs_code` |
   | login only | `err` or `fe` (v1.4, EF2: the step again on a new page, its login field marked invalid) | `login_rejected`, `login_error` |
   | password | `!o` | `done`, `left_origin` |
   | password | `otp` | `needs_code` |
   | password | `err` and not `nq` | `rejected`, `password_error` (EF7: with `nq`, no request seen yet, the watch goes on; at the end `timeout`, `no_request`) |
   | password | `pw`, not `kept` and `mv` (a new page asks again; since v1.4 EF6, bench F15's login side, never in the same document: a page that patched its form, or one that waits for the next document, shows it so) | `rejected`, `asked_again` |
   | password | `pw` or `lg` (a filled field is still shown: the site may be at work), or `ls` (EF6) | keep watching |
   | password | nothing asked (not `pw`, `lg`, `otp`, `err`) and `cap` (v1.4, EF1b: a challenge, "verify you are human"; it may pass by itself) | keep watching |
   | password | nothing asked and `lo` (EF6: a log-in offered, no log-out control; a page on its way to the session may still change) | keep watching |
   | password | nothing asked and `es` (EF8, bench F33: an interim answer, an HTTP error status; the site's own answer may follow) | keep watching |
   | password | nothing asked and `mv` | `done` |
   | password | nothing asked, not `mv` (the same document: an SPA may unmount its form while it signs in and show it again with an error) | `done` only after 10 equal readings (5 s) |

   Otherwise it decides **at the end** by the last reading, settled or not: no reading at all → `timeout`, detail
   `watch`; after a login-only round `!o` → `wrong_site`/`next_step_origin`, `pw` → round 2, `otp` → `needs_code`,
   `err` → `login_rejected`/`login_error`, `cap` (v1.4: a challenge, often the login step again on a new page whose
   field `vaultd` never marked; it may pass by itself, so it never decides early) → `captcha`/`login_step` (EF1b;
   `login_rejected`/`captcha` before), `lg` with `nq` and `st` and not `mv` (v1.4, EF6, bench F27: nothing answered
   the send) → `not_accepted`/`no_effect`, `lg` (the login field stayed) → `login_rejected`/`login_stays`, `ls` (EF6,
   bench F25: the login step drawn anew, its field empty) → `login_rejected`/`login_step`, `es` (EF8, SR-D I2: an
   interim error page still there) → `timeout`/`error_status`, else (the login field is
   gone and nothing is asked: an e-mail link, a confirmation in an app) → `login_sent`; after a password round `!o` →
   `done`/`left_origin`, `otp` → `needs_code`, `err` → `rejected`/`password_error`, `ls` (EF6, bench F25: the site's
   login step again, never `rejected` or `done`) → `login_rejected`/`login_step` with `nq` (no request followed the
   send: the password never left the page), else `timeout`/`login_step` (whether the site took it is unknown: a bot
   check that failed, an expired step), `pw` or `lg` with `nq` and `st` and not `mv` (EF6, bench F27: nothing answered
   the send; the password never reached the site) → `not_accepted`/`no_effect`, `pw` or `lg` with `cap` and `ck` and
   without `em` (EF7, bench F34: a challenge came up after the send beside the form still shown and no error message
   of the site: the challenge held the send; SR-D L1: with the site's error, "Incorrect password" and a challenge
   drawn only after it, the site refused the password and it reads `rejected`) → `captcha`/`password_form`, `pw` or `lg` with `nq` (EF7, SR-D I2: no request
   followed the send, the form changed: the password never reached the site) → `timeout`/`no_request`, `pw` or `lg` →
   `rejected` (a challenge beside a password field that is still asked and that was there before the send does not
   change it: a widget that passes by itself stays on a form that refused the password; and never with `nq`), else (nothing asked) `cap` → `captcha`/`password_step` (v1.4, EF1b: the site waits
   for a person; never `done`), `lo` → `timeout`/`logged_out` (EF6, bench F20's class: the page offers a log-in and
   shows no session; never `done`), `es` → `timeout`/`error_status` (EF8: an interim answer to the end, never
   `done`; on another origin too, before `done`/`left_origin`, SR-D I1), `done` when the last reading has `rs` or
   `mv`, and otherwise
   `timeout`, detail `watch` (the page never settled and never moved: the watch could not tell, and the tab is
   closed). **`done` only when a password went out**; a login-only round never ends `done`. At most two rounds, one
   attempt, no retries: no round ever follows a password round, and a third step ends `no_login_form`, detail
   `rounds`. The whole fill has 45 s (`MaxFill`): when the deadline passes, `done`, `needs_code`, `login_sent` and
   `captcha` stand and every other outcome becomes `timeout`, detail `deadline`.
9. **After every outcome** (SR2 H1), once a value may have reached the page: `clear.js` first sets the cancel mark
   (v1.4, EF4: `<mark>-c` on the top window, step 6's deadline: a page function still at work, one `vaultd` stopped
   waiting for early, by the fill's deadline or a failed call, then fills and sends nothing more), then empties, in
   `vaultd`'s tab and its same-origin frames, every field carrying the fill's mark (copies made with `cloneNode` carry it
   too), every `input[type=password]` (hidden and disabled ones included) and every hidden input whose name, id or
   autocomplete says password. Then:
   - **the URL check** (SR4 L2), before any hand-over: `vaultd` reads its tab's URL from `browser_list_tabs` (what
     the agent would see) and compares it, in Go, with the password it holds until `Fill` returns: as is, and after
     percent-decoding the URL once with `+` read as a space and once without (so a raw value, `url.QueryEscape`,
     `url.PathEscape`, a browser's form encoding and either hex case all match). The login is not compared: many sites
     put it in their next step's URL (a "check your e-mail" page) and show it on the page anyway. A match: `vaultd`'s tab is closed, nothing is handed over and the outcome is
     `no_login_form`, detail `form_method` (the page sent the values by GET with its own script). A URL it cannot read
     (the call failed, the tab is not listed): nothing is handed over, as when `clear.js` could not run, and the
     outcome stands. Nothing of the URL or the values is logged;
   - after `done`, `needs_code`, `login_sent` or `captcha` (the hand-over, D4; after `captcha` so that a person can
     solve the challenge where it shows): `vaultd`'s tab stays open, emptied, and
     `browser_close_tab` closes **the agent's login tab** (as the agent; the tab the target names). The result carries
     `Tab` = `vaultd`'s tab's `browserId` and the report's `tab` is that id, so the agent continues in it
     (`browser_list_tabs` shows it). The tab shares the profile's cookies and the page the login ended on, so the
     site's session is not reloaded away. A failure to close the agent's tab (Paseo refused or did not answer) never
     turns the outcome into a failure: `vaultd` logs the detail code `agent_tab_open` and still reports the tab. When
     `clear.js` could not run, twice (the tab may still hold a value), nothing is handed over whatever the outcome
     (SR3 L2): `vaultd`'s tab is closed, after `done` the agent's tab is reloaded, and the report has no `tab` (the
     agent's own login tab, never closed in that case, is where it starts again);
   - after every other outcome: `browser_close_tab` closes `vaultd`'s tab and the agent's tab is left as it was.

Timings (`paseo.Backend`, tests shorten them): `PageWait` 10 s, `PageGrace` 3 s (v1.1.5: how long a page on an
allowed origin whose snapshot shows no text box is given before the fill goes on, step 2), `Watch` 15 s, `ResultWait`
5 s (with `UploadWait` the round's deadline, step 7; a sign-up's is `SignupResultWait`, 8 s, v1.4 EF4: the agent's tab
can be heavy), `Step` 250 ms (the probe every 2 Steps, the quiet before round 1 2 Steps, the watch's start 4 Steps, the login
opener's polls 1 Step), `UploadWait` 3 s, `OpenWait` 6 s (v1.1.4: the most to wait for a login field after the
opener's click); `MaxFill` 45 s.

`vaultd` reaches only a loopback address. When Paseo is not running, or its tools answer errors, the outcome is
`backend_unavailable`, with no fallback. A Paseo 0.21 daemon password does not stop `vaultd`: Paseo checks the local
credential first, and it makes `vaultd` an owner caller either way (THREATS 4.19).

Same-origin login frames are filled since v1.1.6 (steps 2–4). Cross-origin login iframes stay out of reach (the page
functions cannot read them): they end as `no_login_form` (stage 4's server browser covers them).

#### Sign-up mode (v1.4)

An envelope whose `context` carries `"mode":"signup"` (a `vault_signup` request) reaches the backend as `Mode`
`"signup"`: the phone made the password, the receiver puts it into the **sign-up form of the agent's own tab** and
sends that form. A login (`mode` absent) keeps every rule above, the refusal of sign-up forms included (step 4,
`signup`), and passes no mode to the page functions; a sign-up never fills a login form. Any other `Mode` is
`envelope_invalid`, detail `mode`, before any call.

**The pre-check** (`Precheck`, an optional interface of the backend), before the receiver publishes the request's key,
so that a tab that cannot take the sign-up costs no Face ID; at most 5 s (`MaxPrecheck`), with no value in existence:

1. The owner socket's check, then step 1 (resolve): the tab is the agent's, in its workspace, on an allowed origin
   (`wrong_site`/`tab_origin`, `target_gone`, `backend_unavailable`/`workspace`; Paseo's refusals `paseo_auth`).
2. One `browser_evaluate` of `arm.js` without a `ref`, in check mode (constants `v: "signup"`, `x: true`, the origins,
   a mark, the word lists, and, when the request names a login, `h` = `loginHash(login)` and `e` = whether it has an
   `@`; never the login itself). It adds nothing to the page (its pristine frame is removed before it answers) and
   runs the same checks as the fill below: the origins (`wrong_site`, detail `arm`), the builtins (`tampered` →
   `backend_unavailable`/`page_builtins`), the sign-up rule (`no_signup_form` with its detail), the login field
   (`login_mismatch`). Passing, it answers the rules of the password fields: the largest `minlength`, the smallest
   `maxlength`, the first `pattern` and `passwordrules`. `vaultd` keeps lengths in 1–4096 (else 0) and texts of at most
   512 bytes (the key op's bound, §8.6), valid UTF-8 without control characters (else `""`). vault reads
   `passwordrules` and never passes the `pattern` to the phone (§7.4); the fill checks the pattern itself (step 3).

`loginHash` is 32-bit FNV-1a over the UTF-16 code units of the login with surrounding whitespace (space, tab, LF, FF,
CR, NBSP) cut and ASCII letters in lower case (`alice@example.com` and `  Alice@Example.COM` → 2493822278); a field
"holds the login" in the pre-check when its value has the same hash, at the fill when it is the same text by the same
folding. A false match of the hash (2⁻³²) only moves the refusal to the fill.

**The fill**, within the same 45 s:

1. Step 1 (resolve) as for a login. **No tab of `vaultd`'s, no login opener**: every later call works in the agent's
   tab (the target's). The readiness wait of step 2 (the probe's `rs`, then 500 ms of quiet) runs there.
2. **One round.** `arm.js` without a `ref` and with `v: "signup"` (no `x`) works on the first document that shows a
   password field: the top one, else the first same-origin frame in tree order (depth ≤ 3). It checks the origins and
   the builtins as in step 4 (and, in sign-up mode only, `RegExp` and `RegExp.prototype.exec` as value-path builtins:
   the pattern check runs the password through them), then **the sign-up rule**:
   - *Groups*: the shown password fields of one form, or, without a form, of one container (the nearest of the field's
     5 ancestors holding a shown control that is not a field's adornment). Each group is judged; exactly one passing
     group is the sign-up form; none: the first group's refusal; several: `many_forms`; no password field at all:
     `no_password` (an e-mail-first step: the agent sends it itself and calls `vault_signup` on the password step);
     also `no_password` when every group was refused as a login form (`current_password`, `login_form`) and a shown
     form without a password field reads as a registration (a text-like field that is no search field, a submit
     control reading as a sign-up and not as `signupStop`, no heading reading as `signupStop`): a shop whose
     registration asks only for the e-mail and makes the password itself (v1.4, EF2).
   - *Refused* (`no_signup_form` with the detail): 3 or more password fields (`many_passwords`); a `current-password`
     field, by its autocomplete or its words (`currentPassword`: current, old, obecne, текущий…; `current_password`;
     v1.4: of a field marked `new-password` only the words a person reads, its labels, `aria-label` and placeholder,
     never its id or name, which a site may set to `current-password` on its sign-up form; of a field marked
     `current-password` whose id or name reads as a sign-up, `new-account-password` on a forum's sign-up form, the
     same, EF2; a lone field marked `current-password` by its autocomplete only, no word of it, its id and name
     included, reading as a current password, is none on a form that is plainly a sign-up, EF5: the control that
     sends it reads as a sign-up and no control of the group as a log-in, the top page's path or title reads as a
     sign-up and its title not only as a log-in, no heading of the group reads as a log-in and no link or control of
     the page as a forgotten password; a one-page sign-up whose only password field says `current-password`, the
     bench's F23; the login mode's check never takes that exception);
     a password field that already holds a value (`password_filled`); change-password words on a heading or the
     submit control (`changePassword`: change, reset, zmień, сменить… a password; `change_password`); a form whose
     action leaves the allowed origins (`form_action`). The method is checked only when the browser sends (step 6's
     window listener): a single-page app's form is GET by default and its script sends it.
   - *Evidence* (else `no_signup_form`): two password fields (a new/repeat pair) pass; a group whose every submit
     control (else every control) reads as a log-in (`triggerText`) and none as a sign-up is refused, `login_form`;
     a submit control reading as a sign-up (`signup`: sign up, register, create account, zarejestruj, załóż konto,
     зарегистрироваться, створити акаунт…) passes when no control of the group reads as a log-in; else a password
     field marked `new-password`, a heading of the group (else the nearest one before it) reading as a sign-up, or
     the top page's path and hash reading as one (`signupPath`: register, signup, rejestracja, account/create…) pass
     (for a login's check of the form, step 4, `new-password` only without a log-in sign: a heading that reads as a
     log-in, or a link or control of the group that reads as a forgotten password, v1.4);
     else `login_form` when a control reads as a log-in, `no_evidence` otherwise.
   - The group's first password field must be writable (else `no_fields`). The answer is an object
     `{"a":"armed_signup","d":""}`, or `{"a":<refusal>,"d":<detail>}` (`wrong_site`, `tampered`, `no_signup_form`).
3. The hand-over of step 5, the drop file holding the login and the password. In the page (step 6), before any field
   is filled: the sign-up rule runs again (the page may have changed); **the login field**, among the group's shown,
   text-like fields that are no search, name, address or birthday field: one that already holds the login (left
   alone); else `autocomplete=username`; else, for a login with an `@`, an e-mail field (`type=email`, autocomplete
   `email`, `mailField` words), for one without, a field whose words read as a username (`userField`) that is no
   e-mail field; else none (nothing to fill: the agent typed it). That field holding another value is
   `login_mismatch`, nothing filled; **the password against every password field's `minlength`, `maxlength` and
   `pattern`** (anchored and compiled with the `v` flag, else `u`, as browsers do; an invalid pattern is ignored), else
   `password_rules` with detail `min_length`, `max_length` or `pattern`, nothing filled. Then the login (when its
   field is empty) and the password into the new-password field and its repeat (a repeat the page enables only after
   the first may take up to 1 s, else `not_accepted`/`field_disabled`), each by the paste imitation of step 6;
   nothing else. The value check, the submit control and the send are step 6's, with two changes for sign-ups: a
   control whose label reads as a log-in or as `signupStop` (social and passkey sign-ups, back, cancel, show/hide,
   forgotten passwords, newsletters) never counts, in a form's submit controls too, and sign-up words do not stop
   one; and a form with neither a submit control nor a single button of its own, whose password field says it is a
   new one (`new-password`, or an id or name reading as a sign-up), is sent by the one control outside it, in the
   nearest of its 5 ancestors that holds one, that belongs to no other form and reads as a sign-up (a forum's
   "Sign Up" below its form; v1.4, EF2), with the form's `action` checked and the window's `submit` listener armed as
   for a form, never when several such controls are there or a control tied to the form by its `form` attribute
   reads as a log-in; else `requestSubmit()`. A page error after the click records `submitted`, not `error`.
4. **The slot** (step 7): `submitted` or no slot → the watch, but `submitted` with the detail `wrong_control`,
   `form_method` or `form_action` → `signup_unclear` with that detail (v1.4, SR-D L3: in sign-up mode the page function
   records those after the click as `submitted`, since the page's own handlers ran first and may have sent the form,
   a wizard that reuses the password input, a handler that posts with `fetch` and lets the browser's GET go on; it
   emptied the fields, so there is nothing to watch); `not_accepted`, `wrong_site`, `no_submit` (→
   `no_signup_form`, detail `no_submit`, or `form_method` for a GET), `no_signup_form`, `login_mismatch`,
   `password_rules`, `no_fields` (→ `no_signup_form`), `error` (→ `no_signup_form`/`page_error`, or
   `backend_unavailable`/`page_builtins`), `late` (v1.4, EF4: the page function stopped itself before sending, step 6's
   deadline → `timeout`/`page_late`) → their outcomes, nothing sent; a page that never read the drop file →
   `timeout`/`drop_unread`, judged by one more read of the slot that first sets the cancel mark in the same evaluation
   (`read.js` with `c`, SR-C I3: the last read before the deadline may have run in the page well before it came back,
   and the page function checks the mark before it decrypts, so `armed` then is final; anything else it says decides
   as above); one that read it and never said what came of it before the round's deadline (step 7, with
   `SignupResultWait` 8 s: 3 + 8 s from the arm, 5 s after the hand-over until EF4) → `signup_unclear`/`page_result`
   (from then on it fills and sends nothing, but whether it sent before is unknown: the record stays).
5. **The watch** of step 8, with this table (early: two equal readings with `rs`; at the end: the last reading):

   | reading (in this order) | outcome |
   |---|---|
   | `!o` | `signed_up`, `left_origin` |
   | `err` (a field the fill touched is marked invalid: "e-mail taken") | `signup_unclear`, `field_error` |
   | `pw` and `ac` and not `cap` (v1.4, EF3: the new account's page, logged in: a password change form beside a log-out control, not the sign-up form again) | `signed_up`, `account` |
   | `pw` and `li` (v1.4, EF2: only the site's login form asks for a password: "confirm your e-mail, then log in" after a sign-up it took, or "that e-mail is registered, log in" after one it refused; never `signed_up`, which would mark a login the site may not hold `new`, §7.4) | `signup_unclear`, `login_page` (`captcha` with `cap`) |
   | `pw`, early, not `mv` (v1.4, EF3: the same document still shows a password field, the fill's or a copy a re-render left unmarked, while the site works or a navigation is pending; a browser that evaluates in the waiting document reads the old page until the next one commits) | keep watching |
   | `pw` and `fe` (v1.4, EF3: a field of the agent's part marked invalid beside the form: "username is not available") | `signup_unclear`, `field_error` (also with `cap`) |
   | `pw` and not `kept`, early (a new page asks for a password: the sign-up form again) | with `rz` (v1.4, EF6, bench F28: every field empty, the e-mail too, and no error) `signup_unclear`, `form_reset`; else `signup_unclear`, `asked_again` (`captcha` with `cap`) |
   | `pw` | keep watching; at the end: with `rz` `signup_unclear`, `form_reset` (EF6: a site that made the account and emptied the form without a word, so the agent can check the mail or try the login; still unclear, as a wrong `signed_up` costs more); with `nq` and `st` and not `mv` `signup_unclear`, `no_effect` (EF6, bench F27: nothing answered the send; the record stays, as a request over a socket or from a worker is not counted); else `signup_unclear`, `form_stays` (`captcha` with `cap`) |
   | `bd` (v1.4, EF7, bench F36: the send led to a bare answer document, `{"success":false}`, "Forbidden": never `signed_up`) | `signup_unclear`, `raw_answer` |
   | `otp` | `signed_up`, `code` |
   | `nx` (v1.4, EF2: the password went out on a step that is not the last; the site asks for a username, a birth date; EF4: also an empty field beside a submit control the page keeps disabled) | `signup_unclear`, `next_step` (`captcha` with `cap`) |
   | `es` (v1.4, EF8: an HTTP error status, an interim answer) | keep watching; at the end `signup_unclear`, `error_status` |
   | `cap` (v1.4: the form is gone and a challenge shows, "verifying your request") | keep watching (it may pass by itself); at the end `signup_unclear`, `captcha` |
   | nothing asked | `done`'s rule: early after `mv` or 10 equal readings, at the end with `rs` or `mv`: `signed_up`; else `signup_unclear`, `watch` |

   No reading at all is `signup_unclear`, `watch`. A challenge without a code step or another origin never ends
   `signed_up`: the site did not take the sign-up yet (the record stays, as unconfirmed).
6. **After every outcome**, once the drop file was uploaded or `arm.js` armed the tab: `clear.js` in the agent's tab
   (once more when it fails). The tab stays the agent's and nothing is handed over (`Tab` is empty), except: when the
   clear failed twice, or when its URL carries the password (step 9's check; the outcome becomes
   `signup_unclear`/`form_method`), the agent's tab is closed.

**Sent or not.** A receiver MUST report a sign-up's `timeout` only when nothing was sent (the drop file never
read, the deadline before the upload, or the page function's own word that it stopped before sending, `page_late`):
vault then deletes the record. Once the drop file was uploaded, a sign-up
ends `signed_up` or `signup_unclear` unless the page function or `vaultd` said the form stayed unsent (`not_accepted`, `password_rules`, `login_mismatch`,
`no_signup_form`, `wrong_site`, `backend_unavailable`/`page_builtins`, `timeout`/`drop_unread`, `timeout`/`page_late`): a Paseo failure, a
refusal or the deadline after that point is `signup_unclear` with its detail (`deadline` for the deadline), because
the site may hold the password and vault must keep the record. None of those "unsent" words is said after the click
(SR-D L3: a visibility toggle's type change, a GET or off-site submission stopped after the page's own handlers ran,
read `not_accepted` or `no_submit` and deleted the record until then; now `submitted` with the detail, step 4). `signed_up` and `signup_unclear` stand when the deadline
passes after them.

What changes against a login (THREATS 4.20): the fill no longer runs in a tab no agent script ever ran in, so an
agent that planted a listener in its tab before the call can read the new password. The builtins check, the drop file,
the immediate send and the clear stay.

#### The browser-module backend (interface only)

Target `browser:<session>/<tab>`. This package holds the interface and a stub that answers `backend_unavailable`
(detail `not_implemented`). The browser module does not use it: the plan of a `vaultd` process beside the module,
sending fills to an internal fill API of it, was dropped. The module's main process is a Vault receiver itself, in
mode `sealed` (§8.10): it opens the envelope, checks it as §9.5 does and fills in the person's own browser, which
checks the origins there and never puts password fields' values in snapshots.

### 9.7 Reports and outcome codes

`report` carries `outcome` and an optional `detail` code (`^[a-z_]{1,32}$`): never a value, URL, page text or
origin.

`report` may also carry `tab` (D4, v1.1; `login_sent` v1.1.1; `captcha` v1.4): after `done`, `needs_code`, `login_sent` or `captcha`, the receiver's own tab where the site's session
now continues, which it handed to the agent (it closed the agent's login tab); for the Paseo backend, that tab's
browserId. Syntax `^[A-Za-z0-9._:-]{1,96}$` (`wire.TabSyntax`); an opaque id, never a URL. A `tab` that does not match
is an `invalid` report (the request stays open until a valid one or its deadline). vault keeps a valid `tab` of a `done`,
`needs_code`, `login_sent` or `captcha` report on the request and `vault_wait` answers it as `"tab"` with the sentences of §6.3;
with any other outcome (`not_accepted` and `login_rejected` included: nothing is handed over) the field is ignored. A receiver that sends none (a v1.0 `vaultd`; a receiver that fills in the tab the target names, as the browser module does, §8.10) gets the sentences without a tab; on a `browser:` target `needs_code`, `login_sent` and `captcha` say that the page stays open in the person's browser session (§6.3).

| `outcome` | Meaning | Password sent? | `vaultd`'s tab | vault status |
|---|---|---|---|---|
| `done` | the password was sent and the site no longer asks for it (**only when a password went out**); the report carries `tab` (the Paseo backend's hand-over, §9.6 step 9) (detail `left_origin`: the site then moved to an origin the record does not name) | yes | handed over | `done` (the screen says "logged in, then another site" for `left_origin`) |
| `needs_code` | sent; the site asks for a one-time code (after a password, or after a login-only step); the report carries `tab` like `done` | maybe | handed over | `needs_code` |
| `login_sent` | a login-only step was sent and the site moved on without asking for a password or a code (an e-mail link, an app confirmation); the report carries `tab` like `done` (v1.1.1) | no | handed over | `login_sent` |
| `rejected` | the password was sent and the site still asks for it, or marked it invalid (every filled field is emptied after every outcome, §9.6 step 9); detail `password_error` (an error mark), `asked_again` (a new page asks again), or none (still asked at the end of the watch); never for the site's login step again or a send nothing answered (v1.4, EF6) | yes | closed | `rejected` |
| `login_rejected` | a login-only step was sent and the site did not go on to a password step: the login field stayed (detail `login_stays`) or shows an error (`login_error`; v1.4, EF2: also the step shown again on a new page with its own login field marked invalid), or the step was drawn anew with its field empty (`login_step`, v1.4 EF6; also after a password round when no request followed its send: the password never left the page) (v1.1.1) | no | closed | `login_rejected` |
| `captcha` | v1.4 (EF1b): a login step (detail `login_step`) or a password step (`password_step`) was sent and the site shows a challenge ("verify you are human": §9.6 step 8's `cap`) with nothing else asked: it waits for a person; or (EF7) a challenge came up after a password step's send beside the form still shown (`password_form`: the site may not have taken the password). Never `done`, `login_sent` or `login_rejected`; the report carries `tab` like `done` | no (`login_step`), yes (`password_step`) | handed over | `captcha` (the record is neither marked used nor changed) |
| `not_accepted` | the form did not take the values: a filled field was empty again right after the fill, or a password field held a value of another length, also after one refill (detail `value_reset`), the submit control stayed disabled (`button_disabled`), the click hit a show-password toggle (`wrong_control`), or the browser found the form invalid (`form_invalid`), so nothing was sent (v1.1.1); or (a login, v1.4 EF6) the send drew no answer: no navigation, no request the page function's observers counted, the filled fields as it left them, no error (`no_effect`) | no | closed | `not_accepted` |
| `wrong_site` | a page or frame origin is not in the record's origins (`tab_origin`, `page_origin`, `arm`, `page`), the form would go to another origin (`form_action`), or only the login went out and the next step is on an origin the record does not name (`next_step_origin`) | no, or the login only | closed | `wrong_site` |
| `no_login_form` | no usable fields (`no_fields`; `no_textbox`, no text box in Paseo's snapshot, is sent only by a `vaultd` before v1.1.5), or no way to send the form (`detail` `no_submit`), or a form that would send by GET (`form_method`; also when the URL of the tab to be handed over carries the password, §9.6 step 9: the tab is closed); the login opener (§9.6 step 2, v1.1.4) found no login control (`no_trigger`), several (`many_triggers`), or clicked one and no login field showed within 6 s (`trigger_no_form`) | no, or by the page's own GET | closed | `no_login_form` |
| `target_gone` | the tab or agent does not exist, or the agent did not make the target with `vault_target` in the last 30 minutes (`unbound`) | no | closed | `target_gone` |
| `backend_unavailable` | Paseo (or the browser module) did not answer, refused `vaultd` (`paseo_auth`, §9.6: its agent endpoint turned off or moved), found no owner socket or one that failed its checks (`paseo_socket`, §9.6), could not open `vaultd`'s tab (`new_tab`), or a page builtin that no pristine one can stand in for is not native (`page_builtins`, §9.6 step 4) | no | closed | `failed` |
| `timeout` | the 45 s deadline passed (`deadline`), or a watch could not tell (`watch`: no reading of the page at all, or after a password round a page that asks for nothing but never finished loading and never moved), or the page function outlived its round's deadline and stopped before sending (`page_late`, v1.4 EF4; `page_result`: a login's page function that never said what came of the round), or (v1.4, EF6) after a password round the site's login step again after a request (`login_step`) or a page that offers a log-in and shows no log-out control (`logged_out`): the watch cannot tell what the site did with the password; or (EF7) a password round whose form changed with no request after the send (`no_request`: never `rejected`); or (EF8) an interim answer to the end of the watch (`error_status`: a new document since the send came with an HTTP error status; after a login-only round too, never `login_sent`): never `done`; for a sign-up only when nothing was sent (`drop_unread`, `deadline` before the upload, `page_late`) | maybe (a sign-up: no) | closed (a sign-up: the agent's, stays) | `failed` (a sign-up's record is deleted) |
| `envelope_invalid` | no key, HPKE failed, bad device signature, bad context, bad values (detail `mode`: a mode the backend does not know, a sign-up's context without the phone's mint mark or a marked envelope for a login, or a mode other than the key's; `target`: a target other than the key's, §9.5) | no | closed | `failed` |
| `signed_up` | v1.4, a sign-up: the form was sent and its password fields are gone (detail `left_origin`: the site moved to another origin; `code`: it asks for a code), or the site answered with the new account's page (v1.4, EF3, detail `account`: a password change form beside a log-out control) (§9.6 "Sign-up mode") | yes | the agent's, stays | `signed_up` (the record stays) |
| `signup_unclear` | v1.4, a sign-up: the form was sent, or may have been, and the page still asks for a password or the watch could not tell: an error, a captcha, "e-mail taken" (`field_error` (since v1.4 EF3 also a field of the agent's part marked invalid beside the form), `asked_again`, `form_stays`, `captcha` (v1.4: a challenge shows, never `signed_up`), `login_page` (v1.4, EF2: only the site's login form asks for a password), `next_step` (v1.4, EF2: a further sign-up step asks for more), `form_reset` (v1.4, EF6: the form again, every field empty, no error), `no_effect` (v1.4, EF6: nothing answered the send), `wrong_control`, `form_method`, `form_action` (v1.4, SR-D L3: the page function stopped the form after the click, when the page's own handlers had run), `raw_answer` (v1.4, EF7: a bare JSON or text answer document after the send), `error_status` (v1.4, EF8: an HTTP error status page to the end of the watch), `watch`, `page_result`, `form_method`, `deadline`, or the failed step's detail after the upload) | yes or maybe | the agent's, stays (closed when it could not be emptied or its URL carries the password) | `signup_unclear` (the record stays) |
| `no_signup_form` | v1.4: no sign-up form the fill may take (`no_password`, `many_passwords`, `current_password`, `password_filled`, `change_password`, `form_action`, `login_form`, `no_evidence`, `many_forms`, `no_fields`, `no_submit`, `form_method`, `page_error`) | no | the agent's, stays | the record is deleted |
| `login_mismatch` | v1.4: the sign-up form's login field holds another login than the request's | no | the agent's, stays | the record is deleted |
| `password_rules` | v1.4: the password does not fit a password field's `minlength`, `maxlength` or `pattern` (`min_length`, `max_length`, `pattern`); nothing was filled | no | the agent's, stays | the record is deleted |

A sign-up's outcomes (v1.4) end the request as §7.4 says, which also decides its record: kept (`new` or `unclear`)
or deleted. vault takes `signed_up`, `signup_unclear` and the three refusals for a sign-up only (a login that reports
one fails `internal`, and a sign-up that reports a login's outcome fails `internal` with its record kept `unclear`);
A receiver MUST report a sign-up's `timeout` only when nothing was sent (v1.4 EF4: also `page_late`, a page function
that stopped itself before sending, its fields emptied); after the upload every end is
`signed_up` or `signup_unclear` unless the page function or the receiver knows the form stayed unsent (§9.6 "Sent or
not"). vault therefore deletes the record of a `timeout`, `envelope_invalid` or `backend_unavailable`; any other
failure after the envelope was taken (no report in time, a revocation while filling, a login's outcome) keeps it
`unclear` (vault's side errs towards keeping a password the site may hold). `receiver_outdated` is vault's own failure code for a receiver that published a
sign-up's key without the mode (§7.4). There is no fallback for the sign-up outcomes: a vault that asks for a sign-up
knows them.

`vault` marks the record as used and known to the receiver only for `done` and `needs_code` (a password went out),
and only `done` makes a sign-up's record a login like any other (§7.4); `captcha` changes nothing of the record, as
nothing shows that the site took the password. A
v1.1.0 `vaultd` reports a round that sent the login only as `done` with detail `login_only`; vault (v1.1.1) takes that
as `login_sent` (its `tab` kept, the record not marked used or known, the `login_sent` sentences). A
v1.1.0 `vault` answers `invalid` to the three v1.1.1 outcomes; `vaultd` then sends the report once more with the nearest
v1.1.0 outcome (`not_accepted`, `login_rejected` → `rejected`; `login_sent` → `needs_code`, its `tab` kept) and the
original outcome as `detail`. A `vault` before v1.4 answers `invalid` to `captcha`; `vaultd` sends it once more as
`login_sent` (its `tab` kept: the tab was handed over, and `login_sent` changes no record) with `detail` `captcha`.

### 9.8 Logs

`vaultd` logs to stderr (the plugin or launchd keeps it in a file under `~/Library/Logs/vaultd/`). INFO: state
changes, request ids, outcome codes, kids, fingerprints (the identity key's and the pinned phone's, as the status
shows them), and the pairing code (pairing v2: the public fingerprint of
the pending identity key, which memory mode can only show there). Never: values, the capability, the ticket, private
keys, envelope bytes, file contents, page URLs or origins, the function text of a fill, the owner socket's path.
DEBUG adds step names and timings, under the same rule (the Paseo backend's `paseo fill ended` line). vault logs the same way (request ids, receiver ids, outcome codes; no aliases or sites at INFO).

**The report fallback** (vaultd v1.1.1 with a vault from before it; v1.4 with a vault from before v1.4): when vault
answers `invalid` to a report whose outcome is `not_accepted`, `login_rejected`, `login_sent` or `captcha`, `vaultd`
sends it once more at once with the nearest outcome that vault knows (`not_accepted`, `login_rejected` → `rejected`;
`login_sent` → `needs_code`, its `tab` kept; `captcha` → `login_sent`, its `tab` kept) and `detail` = the real
outcome, and logs it at INFO (the request id, the real outcome, the one sent). Its status (`recent[].outcome`) keeps
the real outcome.

## 10. Paseo plugin

`paseo-plugin/` (v1.1) is a Paseo plugin (TypeScript, `@getpaseo/plugin`, Paseo 0.20.3 or later), installed like any
other, from a reviewed tag or commit (its README says how; never the default branch, L7). It holds no secret, never
sees a value, never talks to the hub: it builds and runs `vaultd`, shows its state, and gives agents `vault_target`.

1. **Builder** (`server/builder.ts`, D1, D2). The plugin finds its checkout through Paseo's config
   (`plugins.vault.path`, its parent is the repository; `go.mod` must name `github.com/devXpro/vault` and `cmd/vaultd`
   must exist) and hashes the sources (`go.mod`, `go.sum`, `vendor/modules.txt`, `cmd/`, `internal/` without tests,
   plus the plugin's version). When `~/Library/Application Support/vaultd/bin/vaultd` was built from that digest, it
   starts it; otherwise it builds:
   - Apple's Command Line Tools for cgo (the Keychain): clang and the SDK under `xcode-select -p` (never
     `/usr/bin/clang`). Missing: state `needs_clt`, the screen's **Install** opens Apple's installer, and the build
     goes on by itself once they are in.
   - Go 1.21 or later from the PATH or the usual places, probed with `GOTOOLCHAIN=local`; none: the official
     `go<toolchain>.darwin-<arch>.tar.gz` from go.dev, checked against the SHA-256 pinned in `builder.ts` (the version
     follows `go.mod`'s toolchain line; a test keeps them equal), kept in `~/Library/Application Support/vaultd/go/`.
   - `go build -mod=vendor -trimpath` with only `HOME`, a system `PATH`, `CGO_ENABLED=1`, `CC`, `SDKROOT` and
     `GOTOOLCHAIN=auto` (nothing of Paseo's environment), then `codesign --force --sign - --options runtime
     --identifier vaultd`, verified (`--verify --strict`, `runtime` among the flags), moved into place atomically. Log:
     `~/Library/Logs/vaultd/build.log`.
   - The states: `checking`, `downloading_go`, `building`, `needs_clt`, `failed` (with a reason: `no_checkout`,
     `unsupported_arch`, `go_download`, `go_checksum`, `build`, `sign`, `io`), `ready`.
   A new ad hoc signature makes macOS ask once more for the Keychain item after each update (Always Allow; D1).
2. **Child** (`server/supervisor.ts`). `vaultd run --backend paseo --paseo-home <Paseo's home> --parent-watch
   [--socket $VAULTD_SOCKET]` (`--paseo-home` v1.1.2: `$PASEO_HOME` of Paseo's
   environment when it is absolute, else `<home>/.paseo`), its stdin a pipe the plugin holds (C5: `vaultd` exits at EOF, so it never outlives
   Paseo), its output in `~/Library/Logs/vaultd/vaultd.log`, its environment only `HOME`, a system `PATH`, `USER`,
   `LOGNAME`, `TMPDIR`, `XDG_RUNTIME_DIR` (v1.2.1: with `TMPDIR` it names the directory of Paseo's owner socket) and
   `LANG`. It is started again after 1, 2, 5, 10, 30, then 60 s when it exits, and at once
   after a build made a new binary. A `vaultd` that already answers on the control socket (an old LaunchAgent, a
   terminal) is used instead and none is started; the plugin looks again every 10 s.
3. **Settings screen** (Settings, Plugins, Vault; D9): one card for the state, in Paseo's language (en, ru, uk).
   - **Preparing**: the builder's line, **Install** (`needs_clt`) or **Retry** (`failed`, with the build log's path).
   - **Not paired** (also `revoked`): the hub's address, prefilled with `status.hub`, and **Connect** → `pair {hub}`.
   - **Pairing**: the QR (`pairing.qr_png`), the code in groups of four, "Waiting for your iPhone" (phase `scan`) or
     "Confirm with Face ID on your iPhone" (phase `confirm`) with a countdown to `expires_at`, and **Cancel** →
     `pair_cancel`.
   - **Paired**: online, the hub's host and the receiver's name, the last login (`recent`), and **⋯** with **Unpair**
     (`unpair`) and the details (fingerprint, versions, log path). `device_changed` shows **Pair again** (unpair, then
     Connect).
   - A problem (`last_error`: `store`, `keychain_denied`, `device_changed`, `revoked`, `unreachable`,
     `paseo_unavailable`, `paseo_auth`, `pair_expired`, `pair_denied`, `pair_invalid`, `poll_superseded`, `rate_limited`) is one
     sentence with its fix.
   There are no name, code or phone-key fields: the name comes from the computer's name (D6) and the phone is pinned
   at the pairing (D7).
4. **RPCs** (the screen to the plugin's server side; they never throw): `vault.status` →
   `{running, error?, status?, prepare: {state, detail, reason?}, child: own|external|starting|waiting|none, log,
   build_log, plugin_version}` (`status` is §9's C4 status); `vault.pair {hub}` (the plugin adds `https://` when no
   scheme is typed and refuses a path, a query, credentials or other schemes with `invalid` before any socket call),
   `vault.pair_cancel`, `vault.unpair` → `{running, error?, status?}`; `vault.install_clt`, `vault.rebuild` →
   `{running: true}`.
5. **`vault_target(browserId)`**, an agent tool every Paseo agent gets when it opens (an `agent.open.before` hook adds
   it; it never throws, because a throwing hook would fail the open of every agent). It returns
   `{"target": "paseo:<agentId>/<browserId>"}`, where `agentId` is the **calling** agent's own id as Paseo reports it,
   never an argument, and tells `vaultd` (control op `target`) that this agent made it, with the agent's title (or its
   provider) cleaned to the label syntax of §8.6. `vaultd` fills a Paseo target only after that, for 30 minutes, and
   names the agent on the confirmation (L6). When `vaultd` is not running or refuses, the tool answers an error and no
   target. It does not check that the tab exists or belongs to the agent's workspace, because the Paseo plugin API has
   no browser or tab listing; `vaultd` does (§9.6 step 1), so a wrong target fails safe with `target_gone`.

The plugin does not proxy vault's MCP tools: an agent reaches `vault_*` the way it reaches any hub module, through its
connector to `https://<hub>/mcp/vault`.

## 11. Manifest

The manifest is the file `hub-module.yaml` at the repository root; it passes `hubctl module check`. In short:

```yaml
contract: 1
id: vault
name: Vault
version: "0.1.0"
http: {port: 8080, health: /healthz, mcp: /mcp, api: /api}
tools: [vault_aliases (read), vault_login (write), vault_signup (write, v1.4), vault_wait (read), vault_reveal (write)]
storage: {database: mongo}
person_delete: true
notify: [alert, confirm]
tab: {title: {en: Vault}, icon: wallet}
forms:
  add:  {site: text url required; login: sealed seal=device username required; password: sealed seal=device
         current-password required; alias: text (optional: empty is the site's domain); hint: text}
  edit: {the same five fields, none required}
  pair: {code: text required scan=qr pins=receiver}
exports: {login: {kind: password, forms: [add, edit], url: site, username: login, password: password}}   # v1.4
limits: {memory: 256m, cpus: 0.5, pids: 128}
```

The `ru` tab title and screen texts come with the translations (X1). Because of `forms`, `autocomplete` and
`seal: device`, an older hub refuses the manifest (strict parse): the hub needs the stage-1 and stage-2 contract before
this module is installed. Because of `scan` and `pins` (v1.1), it needs the hub with trust confirmations (H15). Because
of `exports` (v1.4), it needs the hub with mints and exports (H16, H17): an older hub refuses the manifest.

`http.api` exists for the public sub-path only: every app-scoped request under `/api` (outside `/api/public/`) is
verified and then answered `404`. No `setup`, no `secrets`, no `egress`.

## 12. Requirements on the hub

What vault needs from C1/C2's general mechanisms. None of it is about passwords.

| # | Requirement | From |
|---|---|---|
| H1 | **Bundles.** The device-sealed values of one form submission are sealed together as one bundle that also carries, authenticated, the submission's plain values that the field list marks as bound (vault: `site`). The module gets the bundle opaque, plus the id of the device key it is sealed to. Values of two submissions cannot be mixed. | C1 + C2 |
| H2 | **Phone-only forms.** A form (or its device-sealed fields) can only be submitted from a client that can seal to a device; the web shows it as "use the iPhone app". | C1 + C2 |
| H3 | **Forms opened from a row.** A form opened from a row action tells the module which row (section/row ids) on GET and POST; plain fields can be prefilled by the module. Field-level refusals (`{"error","message","field"}`) keep the other values. | C1 |
| H4 | **Expect.** A re-seal request may carry `expect`: plain bound values the opened bundle must contain exactly; on a mismatch the phone seals nothing and the result is `failed` with reason `mismatch`. The confirmation sheet shows the `expect` values as checked facts. | C2 |
| H5 | **Key statement.** The receiver's short-lived key statement includes the module id, receiver id, kid, `not_after` and a module-chosen nonce (the request id), signed by the receiver identity key (P-256 ECDSA); the phone checks all of them and refuses an expired statement. | C2 |
| H6 | **TOFU per (module, receiver id)** with a separate "Trust receiver <name>, key <fingerprint>?" step and Face ID; a different identity key for a pinned receiver id is refused. The fingerprint function is published so vault and `vaultd` print the same text. | C2 |
| H7 | **Confirm without re-seal** (approve/deny with Face ID, signed decision), for re-pairs. | C2 |
| H8 | **Show on the device.** A confirm whose approval opens a bundle and shows its values on that device for at most 30 s; nothing leaves the device; the module learns only approved/denied/expired. | C2 |
| H9 | **Device routing.** A confirm for a bundle goes to the device that can open it; when that device is gone or cannot confirm, the result says so at once (H10). | C2 |
| H10 | **No device can confirm.** A clear result (`no_devices` or a new reason) as soon as the hub knows that no device of the person can confirm (old app, no keys, device removed). | C2 |
| H11 | **Signed envelopes.** The envelope's plaintext carries the device's signing public key and a signature over the envelope's content (values, context, the key statement), so a receiver can tell the phone's envelope from one that the module or the hub sealed to its public short-lived key. | C2 |
| H12 | **Limits that fit.** Per person per module at least 20 confirms in 10 minutes; `expires_at` up to 5 minutes; a `code` of 4 digits; `context` up to 1 KiB; envelope (base64url) at most 6 KiB. | C2 |
| H13 | **Document actions** (2) and **row actions that open forms**. | C1 |
| H14 | **Autocomplete hints** `url`, `username`, `current-password`. | C1 |
| H16 | **Mint** (v1.5): a confirmation that asks the phone to create a bundle of a module form (given values, values the phone generates under rules, bound texts) and to return it in the result, sealing the same values to a receiver; a decision that covers the returned bundle; delivered only to phones that can approve it, `no_devices` at once otherwise; a password field never among the given values. | family-hub v1.21 |
| H17 | **Export** (v1.5): a tab action the app runs itself (`export`), a manifest mapping of a form's bundles to a password credential (`exports`), and the calls that list the module's items and hand their bundles to the app's session only. | family-hub v1.21 |
| H15 | **Pairing v2** (v1.1): a confirmation that only asks the phone to pin a receiver's identity key (`trust`, no bundle), delivered only to phones that can approve it; a form text field the app can fill from a QR code (`scan: qr`) and whose value the app keeps to check the next trust confirmation against (`pins: receiver`). | S35 A |

As delivered by C1/C2 (the contract wins over the table above where they differ):

- **H1** is generalised: one bundle per submission carries every device-sealed field and **every text field** of the
  submission, bound; there is no per-field mark. `bundle.expect` (H4) names the bound text the phone must find.
- **H5**: the statement also binds the hub URL, and the nonce is the module's `key_nonce`; there is no separate kid
  (it is derived from the key); the layout is C2's Tuple (§3).
- **H6**: the fingerprint is `confirm.Fingerprint` (§3).
- **H1** (FX-M1): a bundle is signed by the phone's own bundle key (`dsealed.v2.…`, §3); the phone opens only the
  bundles it signed, and vault's `expect` binds the record (§7.2).
- **H12**: a `confirm` may live up to 15 minutes (vault uses 2, and 5 for a re-pair); `context` is printable ASCII
  only; at most 5 confirms open and **6** per 10 minutes per person and module (FX-H; vault keeps under it with its
  own budget, §6.4), the first 3 of an hour time-sensitive; `created_at` at most 60 s ahead of the hub's clock and
  `expires_at` at most 15 minutes and 60 s ahead; a 4-digit `code` is allowed. The person may mute a module's
  confirmations: they are still taken and wait in the app's list, so vault sees no difference.
- **H2, H3, H13, H14** are C1's forms: `seal: device` only in a form's fields, row-opened forms, `autocomplete`.
- **H15** is `OutboxItem.Trust` (`ConfirmTrust {id, name, identity}`), the `trust` confirmation feature of a device
  registration, and the form field options `scan: qr` and `pins: receiver` (`PinsKeepSeconds` 600). The answer to a
  trust confirmation is a signed decision with no envelope; `confirm.VerifyAnswer` checks it as any other.

## 13. Live checks

Everything above is covered by tests against fakes and by `internal/interop` (the real `vaultd` against the real
module and a simulated phone, pairing v2 included). What only the live system can show, to be checked by the
coordinator (see also VAULTD.md). For v1.1 the new person's path is items 12 to 14: the plugin installed fresh, no
LaunchAgent, pairing by QR and by code, and a first login with no extra question.

1. A real fill in a Paseo tab: the target tab is the caller's (`browser_list_tabs` answers its workspace and URL);
   `browser_new_tab` as the agent opens `vaultd`'s tab in the same workspace and **shares the cookie partition** with
   the agent's tab (after the fill, vaultd's tab is logged in, which is the one the agent gets); with several browser hosts connected
   `browser_new_tab` answers `browser_host_ambiguous` (then the fill fails closed); the drop file appears under
   `.vaultd-drop/` for well under a second, `browser_upload` accepts the absolute path, and the snapshot shows the drop
   input with a ref. A one-step login, a two-step login, a wrong password, an OTP step (the tab stays open, emptied), a
   page on another origin, a closed tab, Paseo stopped. After `done`, `needs_code` and `login_sent`: the agent's login tab is gone from `browser_list_tabs`,
   `vaultd`'s tab is listed, still logged in on a site that keeps its session in one tab (a bank), and the agent can
   `browser_snapshot` it by the id `vault_wait` names.
2. Leak checks live: an agent snapshot right after a fill, `browser_evaluate` reading every input of `vaultd`'s tab
   after `done`, `needs_code` and `login_sent` (all empty, no value copy in an attribute; the agent drives it now), the log file, the agent's workspace (THREATS 4.2).
3. SR2 C1 live: `window.open(location.href, …, 'width=300')` from `browser_evaluate` with a watcher in the popup, then a
   fill: nothing captured. Whether `vaultd`'s calls through `/_internal/mcp/agents` show in the agent's timeline, or in Paseo's
   daemon log with the page function's text (it holds the drop file's key) or the file path. Whether Paseo refuses a
   foreign `Host`/`Origin` on `/_internal/mcp/agents` (DNS rebinding).
4. H1 live on a fake SPA that hides its form after a `fetch` login, and on an OTP step in the same document
   (`make pagetest` covers both in a headless Chromium).
5. A long `vault_wait` (up to 55 s) through the agent's connector: the assistant's tool timeout.
6. The Keychain item's access list with a signed (`make sign`) and with the plugin's ad hoc build (VAULTD.md), and
   `VAULTD_KEYCHAIN_TEST=1 go test ./internal/vaultd/store -run TestKeychainItems` (a planted `security
   add-generic-password -A` item is refused, then replaced).
7. The plugin on a real Paseo (installing from a tag with `--ref`, the hook on open agents, `vault_target` binding a
   target and the agent's title reaching the phone's confirmation), and its screen in the real app: the QR image (a
   `data:` URI) on the desktop and the mobile client, a row with only an error, the "● Online" trailing text, the
   countdown, and the en, ru and uk texts.
8. Paseo 0.22 (v1.2.1): a fill works through the owner socket (done live on 2026-12-20 against Paseo 0.22.1 with fake
   credentials: `rejected` for a wrong password, `done` and a hand-over for the right one); with Paseo stopped the fill
   ends `backend_unavailable`/`paseo_socket` (`paseo_unavailable`); a fill after a restart of Paseo works; with a
   Paseo daemon password set, fills still work.
9. The real app and the alias (§4.2, §4.3, §7.2): the add form sends with the Short name empty, and the app leaves an
   empty text field out of the bundle (the confirmation then expects the site only and the sheet shows `site` alone
   under "Checked"); a first login saved this way, then a second for the same site: the second form is refused
   `alias_needed` until a Short name is typed, and the first login then shows the badge `Needs a short name` with
   only Edit and Delete; its Edit form opens with the Short name empty and the notice, and saving website, login,
   password and a name mends it. The text the app binds is the text it posts in `values` (no trimming of one but not
   the other), so a login confirmation passes `expect` and shows `site` and `alias` under "Checked"; after a rename,
   the sheet's checked alias is the old one; a bundle of a second login of the same site, put in the first one's place
   in the store, is refused `mismatch` on the phone. A bundle of a login with an alias put in place of a login without
   one passes the phone's check (the site matches): that is why a login without an alias is not used while its site
   is shared (§4.3), and the live check is that it is refused before anything is sent.
10. The hub's confirmation limits against vault's budget (§6.4): seven logins in ten minutes on the real hub end the
    seventh `too_many_confirmations` with nothing pushed; a re-pair while the budget is spent waits and then asks.
11. Direct first logins and the hand-over (D8, D4, §6.2, §7.3, §9.7): with one login saved for a site and a Mac that
    never used it, `vault_login` by the alias and by the site go straight to "Log in to X?" with no pick alert; with
    two logins for the site, or none, the pick appears. After `done`, `vault_wait` carries `tab` and the sentence of §6.3,
    and the tab it names is in `browser_list_tabs` of the agent, logged in, while the agent's login tab is gone.
    Whether real Paseo accepts `browser_close_tab` of the agent's own tab when `vaultd` calls it as the agent (the fake
    does): if it refuses, the agent keeps both tabs and `vaultd`'s log shows `agent_tab_open`; the login still counts.
    A second login by the same agent needs a new `vault_target` (its target named the closed tab).
12. The plugin's build on a Mac as a new person has it (§10): installed fresh with `--ref`, no LaunchAgent and no
    `vaultd` running; without Command Line Tools the screen shows **Install** and the build goes on by itself after
    Apple's installer; with no Go, the pinned archive is downloaded and checked; `codesign --display` of
    `~/Library/Application Support/vaultd/bin/vaultd` shows `adhoc,runtime` and `Identifier=vaultd`. The first pairing
    and every update after it: macOS asks once for the Keychain item, **Always Allow** keeps it quiet until the next
    update, **Deny** shows `keychain_denied` as one sentence. The child stops with Paseo (no `vaultd` left in `ps`) and
    comes back with it; an old LaunchAgent's `vaultd` is used instead of a child until it is removed. Today's pairing
    of a v1.0 `vaultd` keeps working after the update.
13. Pairing v2 by QR and by code (§8.3, D5–D7): **Connect** shows the QR and the code; in the app, Vault, **Connect a
    computer**: the camera scans the QR, or the code is typed by hand (with spaces, dashes or in lower case); one Face ID; the screen
    goes `scan` → `confirm` → **Paired** with the computer's name (a suffix when the name is taken). The three sheet
    cases: the code entered on this phone matches the key ("Matches the code you entered", Approve); a code entered on
    this phone that does not match (one Mac's code entered on the phone, another Mac's code entered on the web: the
    second Mac's confirmation shows "This is not the code you entered", Approve disabled); nothing entered on this phone (the form sent from the web or another phone: the
    fingerprint to compare with the Mac's screen, Approve enabled). Deny and letting it expire end the Mac's screen with
    `pair_denied` and `pair_expired`; **Cancel** ends it with no error; quitting Paseo during a pairing comes back
    unpaired. An old app without `confirm_features: ["trust"]` gets no trust confirmation (`no_devices`, an alert to
    update).
14. A first login straight to Face ID (D8): right after the pairing, `vault_login` by an alias that names one login
    shows the phone "Log in to X?" with its code and nothing else (no pick, no trust step for the Mac); Face ID fills.
    A login approved from another phone of the person (or after a Face ID reset) is refused on the Mac:
    `device_changed`, **Pair again** on the screen.
15. A sealed receiver (§8.10), with the browser module: connected once (its code in Vault's pair form, one Face ID),
    its row and page show the server icon and no re-pair ever waits on the screen. A restart of the module and an
    update (a swap of its container) keep the receiver: no confirmation on the phone, no `disconnected` badge, no
    tripwire alert, and a login right after works. Whether the old and the new process of a swap ever poll at the
    same moment (they must not, §8.10): watch vault's log for a tripwire with `signal` 1 during a swap with a login
    in flight.
16. Sign-ups (v1.4, §6.7, §7.4): one real sign-up on a site the owner wants an account on, through Paseo and (once
    it ships its sign-up mode) through the browser module: the phone's sheet shows "Create a login on <host>?", the
    login and the site to save and "Password: N characters, made on this iPhone"; one Face ID; the form is filled and
    sent in the agent's own tab; `vault_wait` says `signed_up` and the screen shows the login with `new` and the
    `Created` fact. A `receiver_outdated` with a `vaultd` before v1.4. An app before the mint (1.2.0): `no_device` and
    the alert to update.
17. Exports (v1.4, §5): one login and three logins moved to 1Password from the app (the login page's **Move to
    1Password**, the screen's **Move to 1Password…** and its checklist), one Face ID each time; the web's action is
    refused with its sentence.
