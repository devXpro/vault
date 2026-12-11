# vault protocol v1

This document specifies the `vault` hub module, its receiver daemon `vaultd` and the thin Paseo plugin, precisely
enough that the three can be built in parallel. The threat model is in [THREATS.md](THREATS.md).

Words: **MUST**, **MUST NOT**, **SHOULD** as in RFC 2119. "The hub contract" is the family-hub
`docs/CONTRACT.md`. "C1" is the hub's stage-1 contract (module forms, document actions, autofill hints); "C2" is the
hub's stage-2 contract (device keys, device-sealed values, `confirm` items, re-seal, TOFU pinning). Where this
document needs something from C1 or C2 it says so and lists it in [§12](#12-requirements-on-the-hub); when C1 or C2
fix a detail differently (a field name, an encoding), theirs wins and this document follows.

Contents: [1 parties](#1-parties-and-one-login-end-to-end) · [2 layout](#2-repository-layout) ·
[3 formats](#3-identifiers-encodings-and-crypto) · [4 records](#4-records) · [5 screen](#5-the-vault-screen) ·
[6 MCP tools](#6-mcp-tools) · [7 login requests](#7-login-requests) · [8 receiver API](#8-receiver-api) ·
[9 vaultd](#9-vaultd) · [10 Paseo plugin](#10-paseo-plugin) · [11 manifest](#11-manifest) ·
[12 hub requirements](#12-requirements-on-the-hub) · [13 open checks](#13-open-checks)

## 1. Parties and one login, end to end

| Party | Holds | Never holds |
|---|---|---|
| Assistant (a Paseo agent, Claude, ChatGPT) | aliases, request ids, codes, the target string | a login, a password, a capability, any key |
| Hub | routing, the person's devices and their public keys, `confirm` items and results | plaintext record values (only ciphertext passes) |
| `vault` | records (metadata + a bundle sealed to the phone), receivers (public keys, capability hashes), requests | anything that opens a bundle or an envelope |
| Phone (Family Hub app) | the Secure Enclave keys, pinned receiver identity keys | — (it is the root of trust) |
| `vaultd` | its identity key, its capability, a short-lived key per login, the opened values for the seconds of one fill | records at rest |
| Browser tab | the values while the form is filled and sent, then the site's session | — |

```
agent ──1 vault_login(alias|site, receiver, target)──▶ hub /mcp/vault ──▶ vault           ◀─ {request_id, code}
vault ──2 key_needed (long poll answer)──────────────────────────────────▶ vaultd
vaultd ─3 short-lived key, signed by its identity key ──▶ hub /api/vault/public/v1/key ──▶ vault
vault ──4 confirm item + re-seal request (outbox)──▶ hub ──push──▶ phone: Face ID, verify, re-seal
phone ──5 decision + envelope──▶ hub ──POST /hub/v1/notify/result──▶ vault (stores the envelope, cannot open it)
vault ──6 envelope (long poll answer)──▶ vaultd: open, check, fill, send, wipe
vaultd ─7 report {outcome}──▶ vault
agent ──8 vault_wait(request_id)──▶ "Logged in … Log out of the site when you are done."
```

The assistant shows the request's `code` in its chat; the phone shows the same code. The person approves only when
they match.

## 2. Repository layout

One public repository, one Go module `github.com/devXpro/vault`, plus the plugin in its own folder.

```
vault/
├── README.md  LICENSE  hub-module.yaml  Dockerfile  .dockerignore  icon.png (later)
├── go.mod  go.sum                    # github.com/devXpro/vault; requires github.com/devXpro/family-hub (pkg/contract)
├── cmd/
│   ├── vault/main.go                 # the hub module (the only binary in the Docker image)
│   └── vaultd/main.go                # the receiver daemon: pair | run | status | unpair
├── internal/
│   ├── wire/                         # shared by vault and vaultd: receiver API types, request signing, ids
│   ├── origin/                       # shared: site text → origins, default alias, origin matching
│   ├── module/                       # vault: records, receivers, requests, MCP tools, tab, forms, outbox, results
│   ├── store/                        # vault: Mongo storage, per-account data keys under HUB_KEK
│   └── vaultd/
│       ├── state/                    # the state machine and the pull loop
│       ├── keystore/                 # keychain_darwin.go (cgo, Security.framework), memory.go, ticket.go
│       ├── envelope/                 # opening and checking an envelope (HPKE, context, device signature)
│       ├── control/                  # the local control socket for the plugin
│       └── backend/
│           ├── backend.go            # the Backend interface
│           ├── paseo/                # the Paseo tab backend + fill.js (embedded)
│           └── browsermodule/        # stage 4: interface stub only
├── deploy/launchd/vaultd.plist       # LaunchAgent template (paths filled in by `vaultd install`, later)
├── paseo-plugin/                     # TypeScript, thin (§10)
│   ├── paseo-plugin.json  package.json  package-lock.json  tsconfig.json
│   ├── index.server.ts  index.client.tsx
│   └── shared/contracts.ts
└── docs/PROTOCOL.md  docs/THREATS.md
```

- The hub builds the repository root as the Docker build context; the `Dockerfile` builds `./cmd/vault` only
  (`CGO_ENABLED=0`, distroless static, `USER 65532:65532`). `.dockerignore` drops `paseo-plugin/` and `deploy/`.
- `vaultd` is built on the Mac with cgo (Keychain) and, for the server (stage 4), statically without the Keychain
  store (build tag `!darwin` gives the memory store only).
- `internal/wire` and `internal/origin` are the only code both binaries share. Tests of both pin the same vectors
  (`internal/wire/testdata/`).

## 3. Identifiers, encodings and crypto

| Thing | Format |
|---|---|
| Record id | `rec_` + 22 base64url characters (16 random bytes). Internal; never shown to an assistant. |
| Receiver id | `rcv_` + 22 base64url characters. One per pairing **generation**: a re-pair makes a new id (§8.7). |
| Request id | `lr_` + 22 base64url characters. |
| Receiver name | `^[a-z][a-z0-9-]{0,31}$`, unique among the person's receivers that are not revoked. Chosen at pairing. |
| Alias | `^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$`, unique per person, never `recent` (reserved). |
| Request code | 4 decimal digits, unique among the person's open requests. Not a secret: a match check for the person. |
| Pairing code | 10 characters of Crockford base32 (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`), shown `XXXXX-XXXXX`. Input is normalised: upper-case, spaces and `-` removed, `O`→`0`, `I`/`L`→`1`. |
| Capability | 32 random bytes, base64url without padding (43 characters). vault stores only its SHA-256. |
| Re-pair ticket | 32 random bytes, base64url (43 characters). vault stores only its SHA-256. |
| Target | `^[a-z][a-z0-9]{0,15}:[A-Za-z0-9._:/-]{1,200}$`. Opaque to vault. Paseo: `paseo:<agentId>/<browserId>` (§10). |

Encodings: base64url means RFC 4648 §5 without padding unless stated. Times on the wire are Unix seconds (integers).
JSON is UTF-8; unknown fields are ignored everywhere (additive changes only).

Crypto (aligned with C2; C2's final definitions win):

- **Receiver identity key**: ECDSA P-256 with SHA-256. Public keys travel as base64url of the DER SPKI. Signatures are
  64 bytes `r‖s` (raw, as JWS ES256), base64url.
- **Short-lived key**: P-256 key agreement (ECDH), a fresh one per login request, private part in memory only.
  Public part as base64url DER SPKI. Envelopes to it are HPKE (RFC 9180) DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
  AES-256-GCM, base mode. In Go: `crypto/hpke` (Go 1.26+). Info string and envelope framing: C2's.
- **Fingerprint** of a public key: C2's format (proposal: the first 10 bytes of SHA-256 of the DER SPKI in Crockford
  base32, four groups, `K7QX-2M4P-9TRA-ZB3H`). `vaultd` prints it, vault's screen shows it, the phone's trust step
  shows it; all three MUST use the same function.
- **Key statement**: the bytes the receiver signs to vouch for a short-lived key (C2 owns the format; requirement
  H5). Proposal, ASCII, `\n`-separated: `fh-receiver-key/v1`, module id, receiver id, kid, not-after (Unix seconds),
  the short-lived public key (base64url SPKI), nonce (the request id).

## 4. Records

### 4.1 What a record is

| Field | Where it lives | Notes |
|---|---|---|
| `id` | vault | `rec_…` |
| `alias` | vault (encrypted at rest) | §4.3 |
| `site` | vault (encrypted at rest) **and** inside the bundle | the text as the person entered it; vault derives `origins` from it (§4.4) |
| `origins` | vault (derived) | 1–5 origins |
| `hint` | vault (encrypted at rest) | optional, at most 40 characters, typed by the person, e.g. `a•••@mail` or `work`. Shown on the screen and in the confirmation, **never** in an MCP answer |
| `bundle` | vault, opaque | the device-sealed bundle of one form submission (C2 format): `login`, `password`, and `site` bound in (H1) |
| `device` | vault | the id/kid of the device key the bundle is sealed to (from the bundle's header, H1); only that device can approve |
| `created_at`, `updated_at`, `last_used_at` | vault | |

No one-time-code seed (TOTP) in v1. Decision: a seed in the vault would make one approval worth two factors for good,
and a compromised browser at one fill would keep the second factor forever. When a site asks for a code, `vaultd`
reports `needs_code` and the agent asks the person. A later version may add a device-side field whose re-seal output
is the current code only (the seed never leaves the phone); that is a generic C2 extension, not part of v1.

Per person, vault also keeps:

- `recent`: one record id or none (R4). It points at the record the person **added or marked "Use next" last**. It never
  expires and moves only when the person adds or marks another record, or the record is deleted (then none).
- Receivers (§8) with, per receiver, `known`: the set of record ids already approved with that receiver.

Storage: Mongo (`storage.database: mongo`), every document keyed by (`acc`, `person`). `alias`, `site`, `hint` and the
receiver names are encrypted with the account's data key (AES-256-GCM), wrapped by `HUB_KEK`; uniqueness checks load
the person's records (at most 500, a limit) and compare in memory under a per-person lock. `bundle` is stored as the hub
delivered it. Account delete drops the account key and every document; person delete erases the person's records,
receivers, requests and envelopes.

### 4.2 Adding, editing, deleting (R5: phone only)

Records change only through module forms (C1) whose secret fields are sealed to the person's device (C2). The forms
are offered only to clients that can seal to a device; the web cannot add or edit (H2).

Form `add` ("Add a login"), opened from the screen's document action "Add":

| key | label (en) | type / seal | autocomplete | required |
|---|---|---|---|---|
| `site` | Website | text, bound into the bundle (H1) | `url` | yes |
| `login` | Login | sealed to the device | `username` | yes |
| `password` | Password | sealed to the device | `current-password` | yes |
| `alias` | Short name | text | — | no; default §4.3 |
| `hint` | Hint shown on your phone | text | — | no |

Form `edit` ("Change login"), opened from a record row's "Edit" action: the same fields for that record (H3: a form
opened from a row knows the row), none of them required. `alias` and `hint` are prefilled (H3).

- `site`, `login` and `password` all empty: only `alias` and `hint` change (a rename); the bundle stays.
- Any of the three given: all three are required (`required` on the empty ones), and a new bundle replaces the old one
  (AutoFill makes `login` and `password` one tap). There is no way to keep a secret value without entering it: the
  module cannot read the old bundle to merge it.

Field errors (C1's field-level refusal): `alias` `alias_taken` "Another login already has this name. Choose
another.", `alias` `alias_invalid` "Use lowercase letters, digits, dots and dashes.", `site` `site_invalid` "Enter
the website's address, e.g. https://example.com.", `site` `too_many_sites` "At most five addresses.", `login` /
`password` `required` "Required.", form-level `too_many_records` "You have 500 logins, the most a person can keep."

Delete: a row action "Delete" (destructive, with the question "Delete this login? Assistants can no longer use
it."). It deletes the record, removes it from every receiver's `known`, and clears `recent` if it pointed there.
Open requests for it end as `failed` (`record_gone`).

### 4.3 Alias rules

- Default: the **registrable domain** (eTLD+1, `golang.org/x/net/publicsuffix.EffectiveTLDPlusOne`) of the first
  origin's host, lower-case, punycode for IDN. For an IP address or `localhost` the host itself (`127.0.0.1`).
- Unique per person among their records. When the default is taken, the person MUST type one (`alias_taken` on the
  `alias` field, the form stays open with the other values intact where C1 allows).
- The syntax of §3; `recent` is refused (`alias_invalid`).
- An alias is renamed only through `edit`. Receivers know records by id, so a rename keeps them known.

### 4.4 From `site` to origins (shared code, `internal/origin`)

vault and `vaultd` MUST run the same function (`origin.Parse(site string) ([]string, error)`):

1. Split the text on whitespace and commas; drop empty parts. 1–5 parts, each at most 2048 bytes.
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

Lookup by site (for `vault_login(site)`): the assistant's URL is put through steps 2–5 (one part). A record **matches
exactly** when that origin is in its origins, and **matches loosely** when the registrable domain of that origin equals
the registrable domain of one of its origins. Loose matches only order the candidates the phone offers (§7.3).

## 5. The vault screen

The module's tab document (hub contract "Tabs", plus C1's document actions and form actions). `refresh_after` is 15
while a pairing code, a pick or a re-pair is open, else 300. Texts below are the English ones; the module writes the
`ru` ones too.

Document actions (C1, at most 2): **Add** (opens form `add`), **Pair** (creates a pairing code, §8.3).

Sections, in order, each only when non-empty:

1. **Waiting for you** (picks, §7.3, and re-pairs, §8.7). One section per open pick:
   title `<receiver> asks for “<requested>” · code <code>`, footer `Expires at 14:05.`; rows: the candidate records
   (title alias, subtitle site, `detail` the hint), each with the action **Use** (id `pick`); last row "None of these"
   with the destructive action **Decline** (id `decline`). A re-pair row: title `Receiver “<name>” restarted`,
   subtitle `New key <fingerprint>. Approve on your phone.` (no action: the confirm item carries the decision).
2. **Pairing**: when a code is open: title the code `XXXXX-XXXXX`, subtitle `Hub: https://hub.example.com · valid until
   14:05`, footer `Type the code into vaultd pair or the Paseo plugin. It works once.`, action **Cancel**.
3. **Logins**: one row per record, sorted by alias. Title alias; subtitle the first origin's host (and `+N` more);
   `detail` the hint; badge `Recent` (accent) on `recent`. Actions (a row has at most 4): **Use next** (marks
   `recent`), **Show** (§6.5), **Edit** (form `edit`), **Delete**.
4. **Receivers**: one row per receiver that is not revoked. Title the name; subtitle `Key <fingerprint> · seen 2 min
   ago`; badge `online` (success) / `offline` (neutral) / `not trusted yet` (warning, before the phone has pinned it);
   actions **Forget logins** (clears `known`, with a question) and **Revoke** (destructive, question "Revoke
   <name>? It stops working until you pair it again."). Revoked by the tripwire: badge `revoked` (danger) for 7 days,
   subtitle `Two copies used it. Pair again if this was you.`
5. **Recent requests**: the last 20 requests, metadata only: title `<alias or requested> → <receiver>`, subtitle the
   outcome word, `detail` the time (`14:02`, or `yesterday`). No action.

`empty`: title "No logins yet", text "Add one from your iPhone with Add. Assistants can then log in to that site
after you approve on your phone."

Every action is re-authorized by vault against (`acc`, `sub`) and the current state, as the hub contract requires.

## 6. MCP tools

Four tools, all person-scoped (`acc`, `sub` of the identity). Results are MCP tool results with a `text` content
(the sentence the assistant reads) and `structuredContent`. Errors are `isError: true` with a fixed sentence from
§6.6. **No answer, error, timing or status ever depends on whether an alias or a site that the receiver does not know
exists among the person's records.**

| Tool | access | Purpose |
|---|---|---|
| `vault_aliases` | read | the receivers, or the aliases a receiver may use |
| `vault_login` | write | ask to log in on a receiver's tab |
| `vault_wait` | read | wait for a login request's outcome |
| `vault_reveal` | write | show a login on the person's phone only |

(The plan calls the last one `reveal`; tool names share the `vault_` prefix.)

Tool descriptions (manifest and `tools/list`) MUST say: never ask the person to type a password into the chat; never
read, print or copy values of password fields; log out of the site when done.

### 6.1 `vault_aliases`

Input: `{"receiver"?: string}` (receiver-name syntax).

- Without `receiver`: `{"receivers":[{"name":"mac","online":true}]}`, text `Receivers: mac (online), server (offline).
  Call vault_aliases with a receiver to see the logins it can use.` No receivers: text `No receiver is paired. The
  owner pairs one on the Vault screen of the Family Hub.`
- With `receiver`: `{"receiver":"mac","online":true,"aliases":["bank.example","mail.example"],"recent":true}`.
  `aliases` are the receiver's `known` records' aliases, sorted. `recent` is `true` when the person has a `recent`
  record (whether or not it is known to the receiver; the alias is not given). Text: `mac can use: bank.example,
  mail.example. "recent" is the login the owner marked last. Other sites: call vault_login with the site's address;
  the owner picks the login on the phone.`

### 6.2 `vault_login`

Input:

```json
{"alias": "bank.example", "receiver": "mac", "target": "paseo:ag_123/tab_456"}
{"site": "https://bank.example/login", "receiver": "mac", "target": "paseo:ag_123/tab_456"}
```

Exactly one of `alias` (alias syntax, or `recent`) and `site` (at most 2048 bytes). `receiver` names a receiver of the
person; `target` has the target syntax (§3).

Order of checks (each failure is an error of §6.6, and none looks at records): shape → receiver exists and is not
revoked (`receiver_unknown`) → the receiver is online (`receiver_offline`, §8.5) → the target's backend prefix is one
the receiver declared at pairing (`target_invalid`) → limits (`busy`, `rate_limited`) → create the request.

Answer (identical for a known alias, an unknown alias, `recent`, any site):

```json
{"request_id": "lr_x9…", "code": "4821", "status": "waiting"}
```

Text: `Tell the owner the code 4821 and ask them to approve on their phone. Then call vault_wait with request_id
lr_x9….`

The request then follows §7: **direct** when the alias (or `recent`) names a record in the receiver's `known`, or when
exactly one record in the receiver's `known` matches the site exactly (§4.4); otherwise **pick** (the person chooses on
the phone).

### 6.3 `vault_wait`

Input: `{"request_id": string, "wait"?: integer 0–55, default 50}`. Holds the call until the request's status
changes from the one the caller last saw or `wait` seconds pass, then answers the current status.

```json
{"request_id": "lr_x9…", "status": "done", "alias": "bank.example", "message": "Logged in: …"}
```

`alias` only with `done` (the record is known to the receiver from then on). `message` = the text content:

| `status` | Text |
|---|---|
| `waiting` | `Waiting for the owner to approve on the phone (code 4821). Call vault_wait again.` |
| `filling` | `Approved. The receiver is filling the login form. Call vault_wait again.` |
| `done` | `Logged in: the form was filled and sent. Check the page. Log out of the site when you are done.` |
| `needs_code` | `The form was sent and the site now asks for a one-time code. Ask the owner for it. Log out of the site when you are done.` |
| `rejected` | `The form was sent but the site still asks for the password. Nothing more was tried. Tell the owner.` |
| `denied` | `The owner declined. Do not ask again unless the owner tells you to.` |
| `expired` | `Nobody approved in time. Ask the owner whether to try again.` |
| `wrong_site` | `The tab was not on the login's website, so nothing was filled. Open the site's login page in that tab and try again.` |
| `no_login_form` | `No login form was found, so nothing was filled. Open the site's login page itself (not a pop-up) in that tab and try again.` |
| `target_gone` | `The tab is gone, so nothing was filled. Open the login page again and call vault_login with the new target.` |
| `receiver_offline` | `The receiver did not answer, so nothing was filled. Ask the owner to check that it is running.` |
| `no_device` | `No phone of the owner can approve logins. The owner needs the current Family Hub app on an iPhone with approvals on.` |
| `failed` | `The login could not be completed (<code>). Nothing more was tried. Tell the owner.` |

`<code>` in `failed` is one of the fixed codes of §9.7 (`backend_unavailable`, `timeout`, `envelope_invalid`,
`record_gone`, `receiver_revoked`, `no_report`, `internal`). A `request_id` that is unknown, malformed, of another
person, or older than 24 h: error `request_unknown`. Terminal statuses are kept 24 h.

### 6.4 Limits

Per person: at most 3 open requests; at most 20 `vault_login` calls in 10 minutes; one open request per target.
Per receiver: at most 2 open requests. A pick or confirm in flight counts as open.

### 6.5 `vault_reveal`

Input: `{"alias": string}`. Always the same answer, also for an alias that does not exist:
`{"status":"sent"}`, text `If a login named “bank.example” exists, the owner's phone asks to show it there. You will
not see it.`

When the record exists: vault writes a `confirm` with the **show** request (H8) for the record's bundle: the phone,
after Face ID, shows the opened `login` and `password` for 30 seconds and returns nothing to anyone. When it does not:
an ordinary alert to the person, `No login named “bank.example” to show.` Rate: 5 per person in 10 minutes (then the
same answer, nothing sent). The screen's row action **Show** does the same for that row.

### 6.6 Errors

| Code | Text |
|---|---|
| `invalid` | `The arguments are not valid: <what>.` (only shape: e.g. `give exactly one of alias and site`) |
| `receiver_unknown` | `No receiver named “<receiver>”. Call vault_aliases to see the receivers.` |
| `receiver_offline` | `Receiver “<receiver>” is offline. Ask the owner to start it, then try again.` |
| `target_invalid` | `That target is not one receiver “<receiver>” can use. Get the target from the vault target helper.` |
| `busy` | `Another login is already waiting on this tab or receiver. Wait for it with vault_wait first.` |
| `rate_limited` | `Too many login requests. Wait a few minutes and try again.` |
| `request_unknown` | `No such login request.` |

## 7. Login requests

### 7.1 States

```
created ──▶ probing ──(a key arrives: discard it)──┬── direct ─────────────────────────────▶ keying
                                                    └── pick ──▶ picking ──(person taps Use)──▶ keying
keying ──(key arrives)──▶ confirming ──(approved)──▶ approved ──(vaultd takes the envelope)──▶ filling
filling ──(report)──▶ done | needs_code | rejected | wrong_site | no_login_form | target_gone | failed
any open state ──▶ denied | expired | receiver_offline | no_device | failed
```

`probing` is a liveness round trip that every request makes, so that an offline receiver shows the same way for an
alias the receiver knows and for one it does not: vault sends `key_needed`, and when the key arrives it sends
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
| `filling` | 60 s without a report | `failed` (`no_report`) |

`vault_wait` shows `probing`, `picking`, `keying` and `confirming` as `waiting`, `approved` and `filling` as `filling`.

### 7.2 Direct

1. vault sets `keying` and wakes the receiver's long poll with `key_needed` (§8.5).
2. The receiver publishes a short-lived key for this request (§8.6). vault checks the key statement's signature with
   the receiver's identity key, the nonce (= request id), `not_after` (now + 3 to 5 min), and the tripwire (§8.9).
3. vault writes a `confirm` outbox item (C2) **in the same write** as the state change to `confirming`:
   - `id` `vault:<request id>`; `kind` `confirm`; `requires` `device` (and the device named by the record, H9);
     `expires_at` now + 2 min; `code` the request's code;
   - `title` `Log in to <alias>?`; body lines `Site: <first origin>`, `Receiver: <name>`, `Login: <hint>` (when
     set), `Asked by: <Claude|ChatGPT|app>` (from the identity's `clt`);
   - re-seal request: the record's `bundle`; `expect` `{"site": "<record site text>"}` (H4); the receiver
     `{id, name, identity_key, key_statement, key_signature}`; `context` (below).
4. The hub's result (`POST /hub/v1/notify/result`) for `vault:<request id>`:
   `approved` + envelope → store the envelope, `approved`, wake the poll with `envelope`;
   `denied` → `denied`; `expired` → `expired`; `no_devices` / "no device can confirm" (H10) → `no_device`;
   `failed` / `refused` → `failed` (`internal`), the hub's reason logged without content. Repeats are ignored.
   Any other state for a closed request is ignored. On `denied`, `expired` and every failure vault sends `cancel`
   to the receiver so it destroys the key.
5. When the request reaches `done`, the record joins the receiver's `known` (direct ones are already there).

The `context` vault puts in the re-seal request (UTF-8 JSON, at most 1 KiB, C2 carries it unchanged into the
envelope):

```json
{"v":1,"req":"lr_x9…","rcv":"rcv_a1…","alias":"bank.example","target":"paseo:ag_123/tab_456","exp":1765480120}
```

`exp` = the confirm's `expires_at` + 60 s (the latest moment the envelope may be taken, §7.1). `vaultd` checks every
field (§9.5).

### 7.3 Pick

For an alias or site the receiver does not know (including one that does not exist, and `recent` when the recent record
is not known to the receiver):

1. vault sends an urgent `alert` to the person (`id` `vault:pick:<request id>`, no `url`, so a tap opens the vault
   screen): title `Pick a login for <receiver>`, body `Asked for “<requested>”. Code <code>.` `requested` is the
   alias, or the site's origin, cleaned and cut to 64 characters.
2. The screen shows the pick (§5, "Waiting for you"). Candidates: the record the alias names (for `recent`: the
   recent record) when it exists, then exact site matches, then loose matches, then the most recently used records,
   without repeats, at most 20 in all. The person may also add a record first (form `add`) and then pick it.
3. **Use** on a candidate → the request continues as **direct** with that record (key, confirm with Face ID). The
   record joins `known` only when the request reaches `done`.
4. **Decline** → `denied`. Nothing chosen within 5 minutes → `expired`.

The assistant's view is the same in both paths: `waiting` until the confirm's outcome.

## 8. Receiver API

### 8.1 Transport

Every call is `POST https://<hub>/api/vault/public/v1/<op>` (the module's `http.api` is `/api`; the hub's public
sub-path forwards it with `X-Hub-Public`). vault verifies `X-Hub-Public` first (401 without it, hub contract), then
authorizes by the body. Ops: `pair`, `poll`, `key`, `report`, `repair`, `unpair`. Bodies are at most 8 KiB (the hub's
limit); every body of this protocol is under 2 KiB. Answers are JSON, `Content-Type: application/json`.

Request body:

```json
{"p": "<base64url of the payload JSON bytes>", "s": "<base64url of the 64-byte signature>"}
```

The signature is ECDSA P-256 SHA-256 over the ASCII bytes `fh-vault/v1\n<op>\n<p>` (the base64url text of `p`, so no
JSON canonicalisation is needed). vault decodes `p` (at most 4 KiB) only to find the key that must verify it (`rcv`'s
current identity key; for `pair` and `repair` the `pub` in it), verifies the signature, and acts on no other field
before that.

Payload fields common to every op but `pair` and `repair`:

| Field | Meaning |
|---|---|
| `rcv` | the receiver id |
| `cap` | the capability |
| `ts` | Unix seconds; accepted within ±120 s of vault's clock |
| `n` | 16 random bytes, base64url; a `(rcv, n)` seen in the last 5 minutes is refused |

vault authorizes a call when: `rcv` names a receiver of this vault that is not revoked; SHA-256(`cap`) equals the
stored hash (constant-time); the signature verifies with the **current** identity key of that receiver; `ts` and `n`
pass. Otherwise:

| Answer | When |
|---|---|
| `403 {"error":"denied"}` | anything unknown or wrong. The same body and, as far as practical, the same timing for every cause. |
| `403 {"error":"revoked"}` | only to a call whose capability and signature are right for a revoked receiver (kept 30 days). `vaultd` stops and says so. |
| `400 {"error":"invalid"}` | a body that is not `{p, s}`; a payload that is not JSON; after the signature checked, a payload whose fields break this protocol |
| `429 {"error":"rate_limited"}` + `Retry-After` | vault's own limits (§8.8); the hub's own 429 looks the same to `vaultd` |

Hub limits to fit (public sub-path): per client address 30 POST a minute, burst 10. `vaultd` makes about 2.5 POST a
minute while idle (one held poll every ~25 s) and 2–3 more per login.

### 8.2 Payloads by op

| op | Payload (besides the common fields) | Answer 200 |
|---|---|---|
| `pair` | `code`, `name`, `pub` (identity SPKI), `backends` (e.g. `["paseo"]`), `mode` (`keychain` or `memory`), `ts`, `n` — no `rcv`/`cap`; signed by the key in `pub` | `{"rcv","cap","name","fingerprint","ticket"?}` |
| `poll` | `wait` (0–25 s) | `{"events":[…]}` |
| `key` | `req`, `round`, `kid`, `pub` (short-lived SPKI), `not_after`, `sig` (identity signature over the key statement) | `{}` |
| `report` | `req`, `outcome`, `detail`? (§9.7) | `{}` |
| `repair` | `old` (the previous receiver id), `ticket`, `name`, `pub` (the new identity SPKI), `wait` (0–25), `ts`, `n` — signed by the new key | `{"status":"pending"}` / `{"status":"approved","rcv","cap","ticket","fingerprint"}` / `403 denied` |
| `unpair` | — | `{}` (the receiver is revoked) |

### 8.3 Pairing

1. The person taps **Pair** on the vault screen. vault creates a pairing code: 10 characters (50 bits), valid
   **10 minutes**, single use, at most one open code per person (a new one replaces the old). vault stores only
   SHA-256 of the normalised code with (`acc`, `person`, expiry). The screen shows the code and the hub's address
   (`HUB_ISSUER`).
2. The person types the hub address, a name and the code into `vaultd pair` or the plugin's pairing screen.
3. `vaultd` creates its identity key and calls `pair`. vault checks: the code is open and not expired; the
   proof-of-possession signature verifies with `pub`; `name` is free among the person's live receivers
   (`409 {"error":"name_taken"}` otherwise: the person revokes the old one first); `backends` is a non-empty list of
   known prefixes (`paseo`, later `browser`).
4. vault creates the receiver (id, name, identity key, capability hash, backends, mode, created/seen times,
   `trusted: false`), consumes the code, and answers with the capability, the fingerprint of `pub`, and, for
   `mode: memory`, a re-pair ticket. `vaultd` checks that the fingerprint equals its own and prints it.
5. The phone pins the identity key at the first login with this receiver (C2's trust step, H6: "Trust receiver
   <name>, key <fingerprint>?"). The person compares the fingerprint with the one `vaultd` printed or the plugin shows.
   vault marks the receiver `trusted: true` after its first `approved` result.

Wrong codes: vault counts failed `pair` calls across the whole module; after 20 in an hour every `pair` is refused for
15 minutes (`429`), and every open pairing section shows "Pairing is paused for 15 minutes after many wrong codes."
With 50-bit codes this is a denial-of-service guard, not the security of the code.

### 8.4 Capability

The capability names the receiver generation and is the bearer half of every call; the identity signature is the
possession half. Neither alone authorizes anything. It never expires; it ends with a revoke or a re-pair. It is never
logged by vault or `vaultd`, never shown, and travels only inside signed bodies (never in a URL).

### 8.5 The long poll and online state

`poll` with `wait` holds the call until an event is ready or `wait` passes (vault's own maximum 25 s, under the hub's
90 s). A receiver is **online** while a poll is held, and for 40 s after one ended. A newer poll of the same receiver
answers the older one at once with no events.

Events, oldest first, at most 20 per answer:

```json
{"events": [
  {"type": "key_needed", "req": "lr_x9…", "round": 2, "not_after": 1765480300},
  {"type": "envelope", "req": "lr_x9…", "envelope": "<C2 envelope, base64url>"},
  {"type": "cancel", "req": "lr_x9…", "round": 1},
  {"type": "revoked"}
]}
```

- `key_needed` repeats in every answer until a key for that request arrives or the request ends.
- `envelope` repeats until vault gets a `report` for that request or the request leaves `approved`/`filling`; vault
  sets `filling` when it first hands the envelope out. The envelope is deleted on the report or at expiry, whichever
  comes first; vault never keeps one longer.
- `cancel`: destroy the key of that round (without `round`: every key of the request). Sent for the probe key, and
  when the request ends before the envelope.
- `revoked`: stop, wipe the pairing, say so.

### 8.6 Publishing a short-lived key

`vaultd` generates a P-256 key pair, keeps the private part in memory only, and calls `key` with the public part, a
`kid` (8 random bytes, base64url), the event's `round`, `not_after` (from the event; at most 5 minutes ahead), and the
identity signature over the key statement (§3). vault MUST check the statement (signature, receiver id, nonce = `req`,
`not_after` in the future and within 5 minutes) before using it. A round takes exactly one key; see §8.9 for a second
one. Only the key of the latest round is used.

### 8.7 Re-pairing after a restart (memory mode)

A `vaultd` in memory mode (the server) keeps nothing useful on disk: only the **re-pair ticket** (and the hub address
and name, which are not secret). After a restart it has a new identity key and no capability.

1. `vaultd` calls `repair` with the old receiver id, the ticket and the new public key, signed by the new key.
2. vault checks the ticket's hash against that receiver; the receiver is not revoked. **Tripwire**: when the old
   generation is online (§8.5), it is not a restart: revoke + alert (§8.9), answer `denied`.
3. vault writes a `confirm` without re-seal (H7) to the person: title `Re-pair <name>?`, body `It restarted and
   has a new key <fingerprint>. Approve only if you expect this.`, `requires: device`, 5 minutes. The screen shows it
   under "Waiting for you". `repair` answers `pending`; `vaultd` keeps calling `repair` (long poll, `wait` 25).
4. Approved → vault creates a **new receiver generation**: a new receiver id (so the phone's TOFU sees a new receiver
   and asks to trust its key at first use, H6), a new capability, a new ticket; it carries over the name, backends and
   `known`; it revokes the old id. `repair` answers `approved` with them; `vaultd` writes the new ticket (replacing the
   old file atomically) and goes on.
5. Denied or expired → the old receiver is revoked (a ticket used without the person's yes is a sign of theft);
   `repair` answers `denied`. `vaultd` stops and asks for a new pairing.

A ticket is useless alone: it can only ask the person, at a moment they did not expect, and it trips the wire while the
real receiver runs. Keychain mode gets no ticket and never re-pairs: its identity survives restarts.

### 8.8 Revoking

A receiver is revoked by: the person (screen action **Revoke**), `unpair` from `vaultd`, a denied re-pair, the
tripwire, person delete, account delete. Revoking clears the capability hash, `known` and the ticket hash, ends the
receiver's open requests (`failed`, `receiver_revoked`), deletes their envelopes, and answers the next correctly signed
call with `revoked` (30 days). The phone keeps its pin of that receiver id until the person uses "Forget" in the app;
a new pairing is a new id anyway.

vault's own limits per receiver: 6 `poll` a minute (a held poll ends every 25 s), 10 `key` and 10 `report` a minute,
20 `repair` per 10 minutes.

### 8.9 Tripwire

Two live copies of one receiver mean its identity key and capability were copied. vault revokes the receiver and
sends the person an urgent alert, `Vault revoked “<name>”: two copies of it were running. Pair it again if this was
you.`, when:

1. a second `key` for the same request and round carries a **different** short-lived key (a repeat of the same key is fine);
2. a call with a correct capability carries a signature that fails with the current identity key;
3. a call arrives signed by a **superseded** identity key of the same receiver (an old generation after a re-pair);
4. a `repair` arrives while the current generation is online (§8.7).

The request in flight ends as `failed` (`receiver_revoked`) and its envelope, if any, is deleted.

## 9. vaultd

### 9.1 Modes and storage

| Mode | Where | Keeps | Restart |
|---|---|---|---|
| `keychain` | the Mac, under the owner's macOS user (R3), as a LaunchAgent | one generic-password Keychain item: `{hub, name, rcv, cap, identity key (PKCS#8), pinned device keys}` | loads the item, goes on |
| `memory` | the server (stage 4), or tests | everything in memory; on disk only `{hub, name, rcv}` and the ticket (file `0600`) | re-pair (§8.7) |

The Keychain item (service `vaultd`, account `<hub host>/<name>`) is created through Security.framework (cgo) with
an access list whose only trusted application is the `vaultd` binary, so another program of the same user gets the
system's prompt, not the data. `vaultd` MUST be signed with a stable identity (Developer ID) so that an update keeps
access; an ad-hoc build asks again after every update. Hardening for later: a Secure Enclave identity key (needs a
signed, entitled build).

Nothing else of `vaultd` is written to disk: no envelopes, no short-lived keys, no values, no logs with values.

### 9.2 Command line

- `vaultd pair --hub https://hub.example.com --name mac [--mode keychain|memory] [--backend paseo]`: reads the code
  from the terminal (never from argv), pairs, stores, prints `Paired as “mac”. Key fingerprint K7QX-2M4P-9TRA-ZB3H.`
- `vaultd run [--backend paseo] [--paseo http://127.0.0.1:6767]`: the daemon. In memory mode: `--state <dir>` for the
  ticket file; the first start needs `VAULTD_PAIR_CODE` in the environment (stage 4: a sealed setup field of the
  browser module), later starts re-pair.
- `vaultd status`: asks the running daemon over the control socket; prints state, name, hub, fingerprint, online,
  the pinned device fingerprints, a refused device fingerprint (§9.5) and the last error code.
- `vaultd trust-device <fingerprint>`: pins a device key that an envelope was refused for (§9.5 step 3). Only a
  fingerprint `vaultd` has seen and refused is accepted.
- `vaultd unpair`: calls `unpair`, deletes the Keychain item or the state files.

Control socket (for the plugin and `vaultd status`): a Unix socket `~/Library/Application Support/vaultd/control.sock`
(directory `0700`, socket `0600`), one JSON object per line each way:

| Request | Answer |
|---|---|
| `{"op":"status"}` | `{"state","name","hub","fingerprint","online","device_fingerprints","refused_device","last_error","version"}`; `refused_device` is the fingerprint of a device key an envelope was refused for (§9.5) |
| `{"op":"pair","hub","name","code"}` | the status after pairing, or `{"error":"<code>"}` (`name_taken`, `denied`, `rate_limited`, `unreachable`, `already_paired`) |
| `{"op":"trust_device","fingerprint"}` | the status, or `{"error":"unknown_device"}` |
| `{"op":"unpair"}` | the status |

Nothing secret ever crosses the socket in an answer.

### 9.3 States

```
unpaired ──pair──▶ paired/idle ◀──────────────────────────────┐
                     │ key_needed                              │
                     ▼                                         │
                   keyed(req) ──envelope──▶ filling(req) ──report┘
                     │ cancel / not_after                      
                     └──────────────▶ paired/idle
paired ──network error──▶ backoff (1, 2, 4 … 60 s, honouring Retry-After) ──▶ paired
any ──revoked / denied re-pair──▶ revoked (stops; `vaultd pair` again)
memory mode start ──▶ repairing ──approved──▶ paired
```

Several requests may be keyed at once (each with its own key); fills run one at a time per target.

### 9.4 The pull loop

Loop: `poll` with `wait` 25 → handle events in order → poll again at once. `key_needed`: make and publish a key (once per
request and round; on a network failure retry with the **same** key). `envelope`: open and fill (§9.5–9.6), then `report`.
`cancel`: destroy the key. A key past its `not_after` is destroyed by a timer.

### 9.5 Opening an envelope

1. Find the key by the envelope's kid; none → report `failed` `envelope_invalid`.
2. HPKE-open (C2's info string). Destroy the private key immediately after, whatever the result.
3. Check the device signature inside the envelope (H11). The first envelope after pairing pins the device signing key
   (TOFU on the receiver's side; its fingerprint shows in `vaultd status`); later envelopes MUST be signed by a pinned
   key, else `envelope_invalid` and nothing is filled. `vaultd` then remembers (in memory) the fingerprint of the
   refused device key and shows it in `vaultd status` and the plugin: a person whose records live on a second iPhone
   compares it with the fingerprint that phone's app shows and runs `vaultd trust-device <fingerprint>` (or the
   plugin's button), which adds it to the pinned set. The pinned set is kept with the pairing (Keychain item; memory
   mode: lost on restart, pinned again by the first envelope after the re-pair).
4. Parse the context (§7.2): `v` is 1; `req` is the request this key was made for; `rcv` is our id; `exp` is in the
   future; `target`'s prefix is a backend we run.
5. Take `site`, `login`, `password` from the opened values; `origin.Parse(site)` → allowed origins. Any field
   missing or unparsable → `envelope_invalid`.
6. Call the backend (§9.6) with a deadline of 30 s. Then wipe: overwrite the value buffers, drop the references.

Values are handled as `[]byte`, never `string`, from the HPKE plaintext to the backend, and overwritten after use. Go
cannot promise that no copy remains in memory (the JSON decoder, the garbage collector); this is a best effort and
THREATS.md says so.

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
	Fields   Fields    // owned by the caller, wiped by the caller after Fill returns
	Deadline time.Time // at most 30 s ahead
}

type FillResult struct {
	Outcome Outcome
	Detail  string // a short code for logs and the report, never a value, a URL or page text
}

type Backend interface {
	Prefix() string                 // "paseo", "browser"
	ValidTarget(target string) bool // syntax only, no I/O
	Fill(ctx context.Context, req FillRequest) FillResult
}
```

A backend MUST NOT log, store or return a value, and MUST fill only a document whose origin, and whose top-level
page's origin, are in `Origins`, checked inside the page at the moment of filling.

#### The Paseo backend (Mac)

It drives the calling agent's own tab through the Paseo daemon's agent MCP endpoint
(`http://127.0.0.1:6767/mcp/agents?callerAgentId=<agentId>`, Streamable HTTP, `browser_*` tools), the method proven
in the spike: a hidden file input, a `0600` file, `browser_upload`, a page script that fills and sends. No value ever
travels in a tool argument; the page gets them from the file.

Target: `paseo:<agentId>/<browserId>`. Steps:

1. **Resolve.** `browser_list_tabs` as `callerAgentId=<agentId>`: the `browserId` MUST be among the agent's tabs
   (else `target_gone`); its URL's origin MUST be in `Origins` (else `wrong_site`). Resolve the agent's workspace
   directory through the Paseo API (V0 pins the call, §13); never take a path from the target or from vault.
2. **Fresh page.** `browser_navigate` to the tab's current URL (a GET), then wait for the page (snapshot until a
   textbox appears, at most 10 s). This drops any script injected into the page before (by a page or by a misled
   agent). Re-check the top origin.
3. **Find the fields.** `browser_snapshot`; the first textbox ref of the login form, or of a password field. None →
   `no_login_form`.
4. **Arm.** `browser_evaluate` with `ref` = that field and the function `fill.js` (embedded) into which `vaultd`
   writes three constants: the allowed origins, a fresh 256-bit AES-GCM key (base64), the round (`1` or `2`). The
   function, in the field's document: checks `document.location.origin` and `top.location.origin` (refuses when the top
   is unreadable) against the origins → else returns `wrong_site`; adds a hidden `input type=file` labelled
   `vault-drop`; registers a one-shot `change` handler; returns `armed`.
5. **Hand over.** `browser_snapshot` → the `vault-drop` ref. Write the file `<workspace>/.vaultd-drop/<16 random
   bytes hex>.json` (directory `0700` holding a `.gitignore` with `*`; file opened `O_CREAT|O_EXCL`, `0600`) with
   `{"iv": base64, "ct": base64}`: AES-256-GCM of `{"u": login, "p": password}` under the round's key.
   `browser_upload` it; wait 0.5 s; delete it (in a `finally`). The file alone is useless (no key); the key alone (in
   the function text that passed through Paseo) is useless (no file).
6. **In the page** (the `change` handler): reads and removes the input; checks the origins again; decrypts with
   WebCrypto; picks the fields: password = the first visible, enabled `input[type=password]`; login =
   `autocomplete~=username`, else `type=email`, else the visible text input before the password field in the same
   form (a password-less first step: the visible `username`/`email`/text input); sets them through the native value
   setter and fires `input` and `change`; sends with `form.requestSubmit()`, else a click on the form's first
   visible submit button; with neither, clears what it set and records `no_submit`. It records its result on a
   property only this run knows (a random name in the function text) and drops its references.
7. **Read the result** with `browser_evaluate` (`filled`, `submitted`, `no_submit`, `wrong_site`, `no_fields`).
8. **Settle** (at most 5 s), then `browser_snapshot` and classify: a visible password field on an allowed origin and
   round 1 filled only the login → round 2 (steps 4–8 with a new key and file; at most two rounds); a password field
   still there after the password was sent → clear it (a `browser_evaluate` that empties password fields) and
   `rejected`; a one-time-code field (`autocomplete=one-time-code`, or a single short numeric input) → `needs_code`;
   otherwise `done`.
9. On any failure after a field was set: clear the fields it set before returning.

`vaultd` reaches only `127.0.0.1`. When Paseo is not running, or its tools answer errors, the outcome is
`backend_unavailable`, with no fallback (PLAN §7). When the Paseo daemon gets a password (deferred, R2), `vaultd`
needs a bearer token for this endpoint (§13).

Cross-origin login iframes are invisible to the Paseo browser: they end as `no_login_form` (stage 4's server browser
covers them).

#### The browser-module backend (server, stage 4: interface only)

Target `browser:<session>/<tab>`. `Fill` sends `{target, origins, login, password}` to the browser module's internal
fill API (a socket of that module, not reachable from the internet or other modules) and maps its answer to the
outcomes below. The browser module checks the origins inside its own browser and never puts password fields' values in
snapshots. Its transport, authentication between the two containers, and the pairing code as a sealed setup field are
stage-4 work; this package holds the interface and a stub that answers `backend_unavailable`.

### 9.7 Reports and outcome codes

`report` carries `outcome` and an optional `detail` code (`^[a-z_]{1,32}$`): never a value, URL, page text or
origin.

| `outcome` | Meaning | vault status |
|---|---|---|
| `done` | filled, sent, no password field left | `done` |
| `needs_code` | sent; the site asks for a one-time code | `needs_code` |
| `rejected` | sent; a password field is still there (cleared) | `rejected` |
| `wrong_site` | a page or frame origin is not in the record's origins | `wrong_site` |
| `no_login_form` | no usable fields, or no way to send the form (`detail` `no_submit`) | `no_login_form` |
| `target_gone` | the tab or agent does not exist | `target_gone` |
| `backend_unavailable` | Paseo (or the browser module) did not answer | `failed` |
| `timeout` | the 30 s deadline passed | `failed` |
| `envelope_invalid` | no key, HPKE failed, bad device signature, bad context, bad values | `failed` |

### 9.8 Logs

`vaultd` logs to stderr (launchd sends it to a file under `~/Library/Logs/vaultd/`). INFO: state changes, request
ids, outcome codes, kids, fingerprints. Never: values, the capability, the ticket, pairing codes, private keys,
envelope bytes, file contents, page URLs or origins, the function text of a fill. DEBUG adds step names and timings,
under the same rule. vault logs the same way (request ids, receiver ids, outcome codes; no aliases or sites at INFO).

## 10. Paseo plugin

`paseo-plugin/` is a Paseo plugin (TypeScript, `@getpaseo/plugin`), installed like any other. It holds no secret,
never sees a value, never talks to the hub.

1. **Pairing screen** (a client panel or settings page): shows `vaultd`'s status from the control socket (`status`):
   name, hub, key fingerprint, online, the pinned device fingerprints, the last error. A refused device fingerprint
   shows with the advice "Compare it with the fingerprint in the iPhone app" and a "Trust this device" button
   (`trust_device`). When not paired: fields Hub, Name, Code and a "Pair" button → `pair` over the socket. "Unpair"
   → `unpair`. "vaultd is not running" with the launchd hint when the socket is missing. The code is passed straight
   through, never stored or logged.
2. **Target helper**: gives the calling agent the target string for one of its tabs:
   input `{"browserId": "<from browser_new_tab or browser_list_tabs>"}`, output
   `{"target": "paseo:<agentId>/<browserId>"}`, where `agentId` is the **calling** agent's id as Paseo knows it,
   never an argument. It checks that the tab is in the agent's workspace. Exposed to every Paseo agent, no labels (R7).
   How a plugin offers a tool to agents and learns the caller's id is the V0 check (§13). Fallback if a plugin cannot:
   every Paseo agent process has `PASEO_AGENT_ID` in its environment, and the `vault_login` tool description tells
   the agent to build `paseo:$PASEO_AGENT_ID/<browserId>`; `vaultd` validates the pair in step 1 of the backend anyway,
   so a wrong target fails safe.
3. It MAY show recent fills (request id, outcome, time) read from `vaultd status`; nothing else.

The plugin does not proxy vault's MCP tools: an agent reaches `vault_*` the way it reaches any hub module, through its
connector to `https://<hub>/mcp/vault`.

## 11. Manifest

A sketch for V1 (C1's form syntax replaces the `forms` block):

```yaml
contract: 1
id: vault
name: Vault
description: Lets your assistants log in to websites after you approve on your iPhone. They never see the password.
version: "0.1.0"
http: {port: 8080, health: /healthz, mcp: /mcp, api: /api}
tools:
  - {name: vault_aliases, title: List login names, access: read,
     description: The receivers, or the login names a receiver may use. Never shows a login or a password.}
  - {name: vault_login, title: Log in on a receiver, access: write,
     description: Asks the owner's iPhone to approve a login, then the receiver fills the site's form. Log out when done.}
  - {name: vault_wait, title: Wait for a login, access: read,
     description: Waits for the outcome of a login request.}
  - {name: vault_reveal, title: Show a login on the phone, access: write,
     description: Shows a login on the owner's iPhone only. You never see it.}
storage: {database: mongo}
person_delete: true
notify: [alert, confirm]            # confirm: C2
tab: {title: {en: Vault}, icon: wallet}   # plus the ru label
forms: {add: …, edit: …}            # C1 syntax, fields of §4.2
limits: {memory: 256m}
```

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

## 13. Open checks

To be settled by the V0 spike (coordinator, live Paseo) before V5/V6 finish:

1. How a Paseo plugin offers a tool to every agent and learns the calling agent's id (for the target helper), or
   whether the `PASEO_AGENT_ID` fallback is used.
2. Which Paseo call gives `vaultd` the agent's workspace directory (`browser_upload` takes only paths inside it).
3. That `browser_list_tabs` answers the tab's URL; that `browser_navigate` to the same URL gives a fresh document.
4. A long `vault_wait` (50 s) through the agent's connector: the assistant's tool timeout.
5. Whether a git-sourced Paseo plugin can live in a subfolder (`paseo-plugin/`); else it is installed from a local
   path or published as its own repository.
6. When the Paseo daemon gets a password (R2, deferred): how `vaultd` gets a token for the agent MCP endpoint.
