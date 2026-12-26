# vaultd: build, run, operate

`vaultd` is the receiver of [PROTOCOL.md](PROTOCOL.md) §9. This page says how to build and run it, where it keeps
things, and how it is tested. The wire formats follow the hub's C2 contract (`pkg/contract/confirm` of family-hub),
imported as a Go module: keys are base64url of the 65-byte X9.63 point, fingerprints `confirm.Fingerprint`, key
statements `confirm.ReceiverKeyStatement`, envelopes `confirm.OpenEnvelope`.

## Build and sign

```sh
make vaultd                                   # bin/vaultd: macOS, with cgo (Keychain and memory modes), -trimpath
CGO_ENABLED=0 go build -o vaultd ./cmd/vaultd # anywhere: memory mode only
make sign SIGN_IDENTITY="Developer ID Application: <name> (<team>)" VERSION=<tag>
```

`make sign` builds `bin/vaultd` and signs it with `codesign --options runtime --timestamp` and a Developer ID
Application identity, with the identifier `VAULTD_IDENTIFIER` (default `vaultd`), then checks the signature, that the
hardened runtime flag is set, and that the binary carries no `get-task-allow`, DYLD environment or library-validation
entitlement. With the hardened runtime the dynamic loader ignores `DYLD_INSERT_LIBRARIES` (an edited LaunchAgent plist
cannot load code into `vaultd`) and no debugger attaches (no `lldb -p` reading the identity key or a fill's values);
the Keychain item's access list names that signed identity (THREATS 4.19). `codesign` reads the signing identity from
the Keychain: the person who owns it runs the target. Keep the identifier and the team the same across releases, so
that an update keeps the item's access without a prompt. `bin/` is ignored by git: never commit a binary.

An unsigned or ad-hoc build works but gives up both protections; use it for development only.

## Commands

| Command | What it does |
|---|---|
| `vaultd pair --hub https://hub.example.com` | Pairing v2. Shows a code (the new identity key's fingerprint, `ABCD EFGH IJKL MNOP`) and the same code as a QR code; scan it in the Family Hub app (Vault, Pair) or type it there, then approve on the iPhone with Face ID. At that moment the phone pins this Mac's key and `vaultd` pins the phone's key. The receiver's name is the computer's name (cleaned; vault adds `-2`, `-3` when it is taken). Ctrl-C cancels; a code lapses after 10 minutes. When a daemon runs, the pairing runs in it through its control socket; otherwise in this process. |
| `vaultd run [--parent-watch] [--backend paseo] [--paseo-home DIR]` | The daemon. Unpaired, it waits for a pairing over its socket. `--parent-watch` is child mode (below). `--paseo-home` is Paseo's home, an absolute path (default `$PASEO_HOME` when it is absolute, else `~/.paseo`): it names the Paseo daemon's owner socket, which `vaultd` calls (below). |
| `vaultd run --mode memory [--state DIR]` | Memory mode (tests, or a server where nothing can be kept sealed; the browser module does not run `vaultd`, it is a `sealed` receiver of its own, PROTOCOL.md §8.10). The first start pairs with the hub in `VAULTD_HUB` and writes the code to its log and its status; later starts re-pair with the ticket at once: the person approves on the phone (§8.7). |
| `vaultd status` | The running daemon's status: state, hub, name, fingerprint, online, the pinned phone's fingerprint, a pairing in progress, the last error, recent fills. |
| `vaultd unpair` | Tells vault (best effort) and forgets the pairing; the hub stays known for the next pairing. |
| `vaultd forget` | Forgets the pairing here only (vault keeps the receiver until it is revoked on the screen). |

Common flags: `--dir` (default `~/Library/Application Support/vaultd`), `--socket` (default `<dir>/control.sock`),
`--log-level info|debug`.

There is no `trust-device` or `forget-device` any more: the phone that approved the pairing is the only one whose
envelopes `vaultd` opens. Another key (a new phone, a reset of its keys) is refused with `device_changed`: pair again.

## Status and child mode

The control socket's `status` is the Paseo plugin's only view of `vaultd` ([PROTOCOL.md](PROTOCOL.md) §9.2 has every
field): `state` (`unpaired`, `pairing`, `paired`, `repairing`, `revoked`), `mode`, `version`, `hub`, `name`,
`fingerprint`, `device_fingerprint` (the pinned phone: its signing key's fingerprint, as the app lists its devices, so
the person can compare the two once), `online`, `pairing` (only while pairing: `code`, `qr_png`, `expires_at`, `phase`
`scan` or `confirm`), `last_error` and `recent` (request, outcome, time, alias). The plugin starts a pairing with
`{"op":"pair","hub":…}` and cancels it with `{"op":"pair_cancel"}`; both answer `{}`.

The QR code is drawn by [`rsc.io/qr`](https://pkg.go.dev/rsc.io/qr) v0.2.0 (pure Go, BSD-3-Clause, vendored): error
correction M, a quiet zone of 4 modules, 8 pixels per module, encoding exactly the code's 16 characters.

`vaultd run --parent-watch` is for a parent that holds `vaultd`'s stdin (the Paseo plugin runs it as its child): when
stdin reaches its end, because the parent exited or closed the pipe, `vaultd` stops cleanly (fills finish, the socket
is removed). It never outlives its parent, so no LaunchAgent is needed. It removes the socket file only while it is
still the one it made: when the parent already started a new `vaultd` that listens there, the old one leaves it alone.

## Calm polling

The hub allows a module's public sub-path 30 calls a minute per address (burst 10). `vaultd` stays under it: one
poll at a time, at least 1 s between a poll that brought events and the next, no poll at once while vault repeats the
envelope of a fill still running (it waits for the fill, at most 3 s at a time), and one limiter for every call: a
burst of 9, then one every 2.2 s (27 a minute). A login makes six calls (the poll that brings `key_needed`, the probe
key, the poll that brings round 2, the key, the poll that brings the envelope, the report; plus a poll per 3 s of a
fill longer than that), so logins one right after the other drain the bucket. The limiter keeps its last two tokens
for the calls a person waits on once they approved on the phone: the poll while a published key waits for its
envelope, and the report. Every other call waits until the bucket holds more than those two, so the waiting falls on
the calls before the confirmation. Measured against `vaulttest` and the real module with the phone approving the
moment it can: three logins right after a pairing each end about 1 s after the approval, their keys reach vault
within 8 s (vault waits 10 s for each), no 429. A 429 holds every call, urgent or not, for its `Retry-After` (at least
2 s); the poll loop backs off from 2 s, doubling to 30 s, with jitter. `last_error: rate_limited` says it happened.

## Where things are

| What | Where | Secret |
|---|---|---|
| The pairing: hub, issuer, name, receiver id, capability, identity key (PKCS#8), the pinned device key (the phone that approved the pairing) | Keychain item, login keychain, generic password, service `vaultd`, account `<hub host>/<name>/<receiver id>` (`<hub host>/<name>` for a pairing made before) | yes |
| Which item: hub, issuer, name, receiver id, account; after an unpair only the hub, for the next pairing | `<dir>/config.json` (0600, directory 0700) | no |
| Control socket | `<dir>/control.sock` (0600) | no |
| Memory mode: hub, issuer, name, receiver id, the pinned device key (public); the re-pair ticket | `<state>/state.json`, `<state>/ticket` (0600) | the ticket only asks the phone |
| Short-lived keys, envelopes, values | memory only, for one request | yes |
| The drop file of a Paseo fill | `<agent workspace>/.vaultd-drop/<random>.json` (0600, directory 0700 with a `.gitignore` of `*`), for well under a second | AES-GCM ciphertext; the key is only in the page function |
| Logs | stderr; under launchd `~/Library/Logs/vaultd/vaultd.log` | never a value, capability, ticket, private key, envelope, URL or origin (the pairing code is a public fingerprint) |

## The Keychain item and its access list

`vaultd` creates the item through Security.framework (cgo, `internal/vaultd/store/keychain_darwin.go`) with an access
list (`SecAccessCreate`) whose only trusted application is the `vaultd` binary itself
(`SecTrustedApplicationCreateFromPath(NULL)`). Another program of the same user that asks for the item gets the
system's prompt, not the data.

`vaultd` never adopts an item it did not create (SR2 M3). A new pairing deletes whatever item sits under its account
(the account ends with the receiver id, which nobody knows before vault's answer, so nothing can be planted for it in
advance), adds its own, and checks that the new access list names `vaultd` alone for decrypting. Every later write
and every load first check that the access list lets no application decrypt without a prompt; an item
that fails is refused (`last_error: store`, log "readable by other programs"): unpair and pair again. A planted item
(`security add-generic-password -A …`) therefore never holds `vaultd`'s identity key.

macOS records the trusted application by its code signature's designated requirement:

- **Developer ID signed**: the requirement names the team and the identifier, so an updated `vaultd` signed the same
  way keeps access without a prompt.
- **Unsigned or ad-hoc signed** (a local `go build`; Go's linker ad-hoc signs on Apple silicon): the requirement is the
  binary's hash. After every rebuild macOS asks "vaultd wants to use your confidential information stored in vaultd in
  your keychain". "Always Allow" trusts the new build; "Deny" leaves `vaultd` unpaired with `last_error:
  keychain_denied`. The prompt appears in the user's session; until someone answers, the daemon waits.

These APIs are deprecated but are the only way to set an access list on the file-based login keychain; the data
protection keychain needs an entitlement, so a signed and entitled build (and a Secure Enclave identity key) is later
hardening.

## The hub string

`--hub` is the address `vaultd` calls. Key statements and envelopes are bound to the hub's public URL (`HUB_ISSUER`),
which vault names in its pair answer (`hub`); `vaultd` keeps that value as the pairing's `issuer` and uses it for
everything it signs or checks. The two may differ (a hub reached through another name); a pairing made before the
answer carried `hub` falls back to the typed address.

## Logs

INFO: state changes, request ids, outcome and detail codes, key ids, fingerprints, receiver ids, and a report a vault
from before v1.1.1 refused as an unknown outcome and that went again as the nearest one it knows (`report refused: vault
does not know the outcome`, [PROTOCOL.md](PROTOCOL.md) §9.8). DEBUG adds the Paseo backend's step outcomes (`paseo
fill ended`). The page functions' text, snapshots, Paseo's error texts and the owner socket's path are never logged.

## Fills (the Paseo backend)

A fill has 45 s from the envelope ([PROTOCOL.md](PROTOCOL.md) §9.6): at most 10 s for the login page in `vaultd`'s tab
(it goes on at once when Paseo's snapshot shows a text box, else 3 s after the page reached an allowed origin, v1.1.5)
and 10 s more for it to finish loading, 500 ms of quiet, then the login opener (v1.1.4), then a round (the page function fills like a password
manager, checks that the values took and clicks the form's submit control; it has a deadline of 8 s from its arm, a
sign-up's 11 s, and `vaultd` waits for its result until that has passed: v1.4 EF4), then a watch of
the page from outside of at most 15 s (a probe every 500 ms, an early end when two readings agree), then maybe the
password round and its watch. A watch ends 3 s before the deadline, so the clear, the hand-over and the report still
fit; vault waits 75 s for the report. The round's type is what the page function answers when it is armed: `armed`
(no fillable password field shown: a login-only round, whose drop file carries the login only) or `armed_password`;
no round follows a password round. After a password round `done` comes early only after a navigation (`mv`) or 5 s of
the same page asking for nothing; at the end of a watch that never saw the page settle or move it is `timeout`/`watch`.
The outcomes it can end with: `done` (only when a password went out), `needs_code`, `login_sent` (the login went
out and the site asks for nothing more: an e-mail link, an app), `rejected`, `login_rejected`, `not_accepted` (the form
did not take the values; nothing sent), `captcha` (v1.4: a login step or a password step went out and the site shows a
challenge that waits for a person, never `done`), and the failures of §9.7. After `done`, `needs_code`, `login_sent`
and `captcha` the agent
gets `vaultd`'s tab, unless its URL carries the password (then the tab is closed and the outcome is
`no_login_form`/`form_method`) or cannot be read (closed, the outcome stands). The page functions strip every `data-*`
attribute of the fields they fill when they empty them, so a page's own scripts that read their `data-*` (a mask helper,
unobtrusive validation) may fail in the handed-over tab.

**Pop-up logins and search boxes (v1.1.4).** Before round 1 only, `open.js` checks whether the page shows a field a
fill can take. When it does not (the login form of a pop-up login site is behind a control such as "Log in"), it
looks for exactly one login control of the allowed site by its label and its code attributes (the word lists
`js/words.json`, with stop words for log out, sign up, forgotten passwords and social logins), clicks it, once per
fill, and `vaultd` waits up to 6 s for the login field, then 300–700 ms more before round 1. No control: the outcome is
`no_login_form`/`no_trigger`; several: `no_login_form`/`many_triggers` (nothing clicked; since v1.1.5 only after 6 s
in which no login field showed either, as a slow page may draw its form late); a click after which no login field
shows: `no_login_form`/`trigger_no_form`. A link to another origin is never clicked, and nothing is uploaded and no
value is in the page while this runs. The log says `opened the login pop-up` at INFO, without the control's label. Both
`open.js` and `arm.js` treat a search field (`type=search`, a search role or form, a name or placeholder such as
`q`, `search`, "Szukaj") as never a login field: it is never filled. Since v1.1.5 a page whose fields Paseo's snapshot
does not show (a field with opacity 0, a pop-up appended past the snapshot's cut after about 1500 nodes) is filled all
the same: `arm.js` then runs without an element, on the top document, and inserts its drop input as the first child of
the body, where the snapshot still shows it.

**Sign-in widgets in a same-origin frame (v1.1.6).** When the top document has no login field, `open.js` and `arm.js`
look into same-origin frames (depth ≤ 3) and fill there; the drop input still goes into the top document's body. When
none of the snapshot's text boxes arms (a search box at the top, the form in a frame), each round runs `arm.js` once
more without an element. A field clipped to nothing by a collapsed `overflow: hidden` wrapper (a later step's password
field kept in the DOM) is not visible, for the fill and the watch alike; a button labelled as a stop word ("Sign in with
Passkey") never counts as the form's only button, and the opener never clicks an element holding an iframe. A login
form in a cross-origin frame is still out of reach: `no_login_form`.

**Sign-ups (v1.4).** A fill whose envelope says `mode` `signup` fills the sign-up form **in the agent's own tab**
(no tab of `vaultd`'s, no login opener, no hand-over): `arm.js` in sign-up mode puts the login into the form's login
field when it is empty and the password into the new-password field and its repeat, after checking it against their
`minlength`, `maxlength` and `pattern`, and sends the form at once; the watch then says `signed_up` (the password
fields are gone, or the site shows the new account's page, EF3) or `signup_unclear` (still there, or it could not
tell); the tab is emptied and stays the agent's.
Refusals: `no_signup_form` (no sign-up form: a `current-password` field, three password fields, a filled password
field, a login form…), `login_mismatch`, `password_rules`. Before the key of a sign-up request is published, the
backend's `Precheck` (at most 5 s, no value in the page; at most two at once) runs the same rule on the agent's tab
and reads the password rules for the phone's generator. `vaultd` fills in sign-up mode only an envelope the phone
marked as a mint's (`confirm.Envelope.Mint`), opened with the key of that sign-up and target; anything else is
`envelope_invalid` (detail `mode` or `target`), so a stored login never reaches the agent's tab. A login, for its part,
refuses a form the sign-up rule takes on positive evidence (`no_login_form`, detail `signup`). PROTOCOL.md §9.5 and
§9.6 "Sign-up mode" have every step, THREATS.md 4.4 and 4.20 what filling in the agent's tab gives up.

**Paseo 0.22 and its owner socket (v1.2.1).** Paseo 0.22 serves its agent endpoint at `/_internal/mcp/agents` and
takes a caller that names an agent with `?callerAgentId=` only with that agent's capability token, the daemon password,
or on the daemon's **owner socket** without an Authorization header; the old `/mcp/agents` answers `404`. `vaultd`
calls the owner socket: `owner-<the first 16 hex digits of the SHA-256 of --paseo-home>.sock` in
`$XDG_RUNTIME_DIR/paseo` when that is an absolute path, else in `$TMPDIR/paseo-<uid>` (a path over 103 bytes moves to
`/tmp/paseo-<uid>`), as Paseo finds it (PROTOCOL.md §9.6). Before each fill it checks the socket as Paseo makes it: a
socket of this user that group and others may not use, in a directory of this user that they may not use either,
neither of them a link, before each fill and again before every connection; so only a process of this user can have put it there (THREATS.md 4.19 has what is left). No socket (Paseo not running) or a
failed check ends the fill `backend_unavailable` with detail `paseo_socket` before any call, and `vaultd status` shows
`last error: paseo_unavailable`. No credential is read or sent. When Paseo refuses (`401`, `403`, `404` or `429`) the
fill sends nothing more; before a value could reach the page, it ends `backend_unavailable` with detail `paseo_auth` and
`vaultd status` shows `last error: paseo_auth` until a later fill reaches Paseo; the Paseo plugin says to update it and
restart Paseo. Typical causes: Paseo's agent endpoint turned off, or a Paseo that moved it again (as 0.22 did to
v1.2.0 and older, whose fills ended `target_gone`/`list_tabs`).

## Tests

```sh
go test -race ./...
golangci-lint run ./...
VAULTD_KEYCHAIN_TEST=1 go test ./internal/vaultd/store -run TestKeychainItems   # the real login keychain, opt-in (plants an -A item)
make pagetest      # the page functions in a headless Chromium against local fake sites (Node, Playwright's headless shell and chromium)
```

Two layers. `internal/interop` runs the real `vaultd` daemon against the real vault module (its HTTP handler and core,
with the hub's signed public header in a thin shim) and a simulated phone: pairing, a whole login, a quick restart
and a clone (skipped until the module serves pairing v2). Everything else runs against fakes: `internal/vaultd/vaulttest`
(vault's receiver API with pairing v2, `pair_start` and `pair_wait`; it plays the person who enters the code and the
phone that approves or denies, repeats envelopes until their report as vault does, can rate-limit like the hub, and
with `V110` refuses the v1.1.1 outcomes as a v1.1.0 module does, and with `V13` `captcha` as a v1.3 module does, for
the report fallback; and it seals envelopes as the
phone does with `confirm.SealEnvelope`) and `internal/vaultd/backend/paseo/paseotest` (Paseo's agent MCP endpoint and
a simulated login page that decrypts the drop file as the page function does, with the agent's tab and the tab
`vaultd` opens; the probe's readings can be scripted as a sequence before round 1 and after each round, which
`TestWatch` uses for every row of the watch's table, the real-bank regression first: a login-only round whose login
field stays is `login_rejected`, never `done`; `TestRoundType` pins the round's type to the arm answer and the
login-only drop file without the password; `TestURLBackstop` the URL check before a hand-over; the fake serves on an
owner socket as Paseo 0.22 does, and `TestNoAuthorizationHeader`, `TestRefusedAtAnyStep` (no request after a refusal, a
403, a 404 and a 429 too), `TestOwnerSocketChecks` (no socket, open modes, links, a file), `TestOwnerSocketOfAnotherUser`, `TestDialChecksTheSocket`, `TestPaseoRestartBetweenFills` and `TestOwnerSocketPath`
(Paseo's path rule) pin the transport, and the daemon's `TestPaseoAuth` the `paseo_auth` and `paseo_unavailable` last
errors). No Go
test calls the real Paseo daemon or opens a browser. `make pagetest` (`fill/pagetest`) runs the
real `open.js`, `arm.js`, `probe.js`, `clear.js` and `read.js` in a headless Chromium of its own (a temporary profile, two local
origins, fake credentials): the SR2 C1 attacks (a popup watching `window.opener`, a form moved to another origin, a
GET form, replaced builtins) and H1 (an SPA that hides its form, a code step in the same document with hidden copies),
with a control test that shows the old in-tab fill leaking; and SR3 M1 (a classic login page the browser keeps in its
back-forward cache comes back empty when the agent goes back), with a control that shows the cache bringing a
password back. Those two run in Playwright's Chromium in the new headless mode without Playwright's
`--disable-back-forward-cache`: the headless shell never keeps a page in that cache.
`TestOpenerReady`, `TestOpenerNoForm`, `TestOpenerClicked`, `TestOpenerNeverReady`, `TestOpenerOnlyBeforeRound1` and
`TestOpenPause` cover the login opener with the fake's `Popup` script (by default `open.js` answers `ready`): one click
attempt per fill at most, none in round 2, nothing uploaded when no login field shows, the word lists passed unchanged.
`TestNoTextboxPopup`, `TestNoTextboxFormShown`, `TestNoTextboxNoTrigger`, `TestNoTextboxOffOrigin`,
`TestNoTextboxPopupRejected` and `TestTextboxNoGrace` cover a page whose snapshot shows no text box (the fake's
`NoTextbox`; `ArmRefs` records the ref of every `arm.js` call): the grace, the arm without a ref, and no change when a
text box shows.
`TestNoLeak` runs whole logins with a marker password and looks for it in the logs, every body sent to vault, every
Paseo tool argument, the status and every file left behind.
Sign-ups (v1.4): `signup_test.go` runs the backend in sign-up mode against the fake with `Signup` (the agent's tab is
the page): the watch's table, the refusals of the arm and of the slot, "sent or not" after the upload, the tab
backstops, the pre-check (its two calls, the login's hash instead of the login, the rules' sanitising, its 5 s bound);
`make pagetest` runs `arm.js` in sign-up mode on fake sign-up pages (one page with a repeat and terms, e-mail first,
password only, a formless React-style form, a frame, a login form beside a sign-up form, password changes, `maxlength`,
`minlength` and `pattern`, an error after sending, a login form in sign-up mode and a sign-up form in login mode, value
hooks), plus a control test that shows the residual of THREATS 4.20. The fill bench's first live wave (the tests named
`EF1`) added a page per finding, each with the real site's pattern and none of its code: a `new-password` field whose id
reads `current-password`; a wrapped `setAttribute` with a `toString` that prints it as native (the pristine realm
still stands); a tracking script's wrapper of the value setter, a function and a `Proxy`, and decode and `RegExp`
hooks in a sign-up (the pristine builtins serve, the hooks see nothing, the site gets the values); a login form with
`new-password` and a neutral button beside a log-in heading or a forgotten-password link (filled) or without (refused);
and the challenges `probe.js` reads (`cap`: a checkbox frame, a widget in a closed shadow root, "verifying your
request", never an invisible badge, a hidden pop-up or a token field), with a sign-up answered by a challenge
interstitial, one answered by its form again behind a checkbox, and an e-mail step answered by itself behind a
challenge. The challenges' frames are answered by the test's own route, never the network. `EF1b` adds a password
step answered by a "verify you are human" page (`cap` with nothing asked: `captcha`, never `done`) and a zone.js-style
page (the global `Promise` replaced, the native `then` patched, timers and listener methods wrapped, made up after
zone.js's documented behaviour, no third-party code) where a login, a sign-up and a login in a frame go through and
no wrapper of the page ever sees a value, the plain text or the drop file's key, and a `Proxy` as the intrinsic
`Promise`'s `constructor` (at the arm, in the pre-check, or set by an agent after the arm) is refused; `internal/interop`
runs a `captcha` report end to end (the tab handed to the assistant). The bench's second wave (`EF2`) adds: a
server-rendered sign-up and login whose script marks an emptied required field invalid once submitted, posting to a
slow endpoint, where the page's own run of `probe.js` in the waiting document reads no `err` (the filled fields are
emptied without events after a native POST) and the site gets the values; a sign-up the site answers with its login
page (`li`: `signup_unclear`, `login_page`), with the sign-up form again or beside a login form (no `li`); a sign-up whose password step is followed by
a username and a birth date (`nx`), and a welcome page with a profile and a newsletter form (no `nx`); an
identifier-first login the site answers with the same step on a new page, its field marked invalid (`fe`), beside a
passwordless step (no `fe`); a forum's
sign-up (a `current-password` field named `new-account-password`, "Sign Up" below the form, a path that says nothing)
filled and sent by that control, never "Log In" or the toggle, its login page still refused; and a login form beside
an e-mail-only registration form (`no_password`) or a newsletter form (`current_password`). The same pages' old and new
page functions were also run in Camoufox (the browser module's engine, main-world evaluation), outside the repo.
The site campaign (`EF3`) adds: a sign-up the site answers with the new account's page (`ac`: a password change form
beside a log-out link, shown or as a path in a closed menu), without a log-out control or with the sign-up form again
(no `ac`); a sign-up whose page patches the form back to its own markup (the fill's marks dropped) and sends it 3 s
later, where the waiting document reads the password field neither kept nor moved, then the code step; a framework
login whose type=button "Log In" sits beside a show-password button outside the field's wrapper (clicked, never the
toggle, no submission event, the URL clean), beside a real GET form (still `form_method`, nothing sent); solved
challenges (a token in the response field: no `cap`) and a sign-up answered "username is not available" by Bootstrap's
`is-invalid` or `aria-invalid` beside a solved and an unsolved challenge (`fe`); and a PWA sign-up whose view tracks
each field's value as React does and checks its own state on submit (the fill's values reach the state, the form goes
out), with a control that a write through the field's own setter does not.
`EF4` adds: a page whose own busy loop holds the fill function past its round's deadline, at the drop file's change
event, in a field's focus and between two fields, in sign-up and in login mode (the function stops before it decrypts,
before a field or between two fields, records `late`, the fields stay empty, nothing is sent), with a control that
without the deadline the same page gets the values and the submission after the wait; the clear's cancel mark before
the drop file is read and between two fields (`late`/`cancelled`); a consent manager that wraps `createElement`,
`appendChild` and the other ways to add an element, the event methods (with a bookkeeper that keeps what an event
carries), the timers and `toString` (the pristine frame parsed into place, the pre-check passes, the sign-up and the
login go through, no wrapper sees a value; with `insertAdjacentHTML` wrapped too, refused as before); a forum's
full-page login whose "Log In" is a `type=button` tied to the form by its `form` attribute (clicked, the forum's own way
in, no native submission; a wrong password keeps the form: rejected), with a control that `requestSubmit()` sends the
form natively to an address that only leads home, not logged in; and a second sign-up step that says no sign-up but
keeps its submit control disabled until a username is given (`nx`). Pages like the deadline and cancel-mark ones were
also run in Camoufox, outside the repo.
`EF5` adds: a browser monitoring agent's page (its global `Promise` a function that makes the native's promises with
`Reflect.construct`, the native `then`, `appendChild`, the listeners, timers and `XMLHttpRequest` wrapped: the sign-up and
the login go through, no wrapper sees a value, the plain text or the key); a consent manager that wraps every way to add
a node it knows of and the DOM actions that may send, in an older shape and a newer one whose wrapped `contentWindow`
getter puts its wrappers into every new realm (the frame surrounded by a range and read at its index, the sign-up and
the login go through, no wrapper sees a value; with `surroundContents` wrapped too, refused); a fake `contentWindow` and
a frame the page planted at an index (never judge); a one-page sign-up whose only password field says
`current-password` (the new password goes in; refused with a forgotten-password link, a log-in heading, a "Current
password" label or a log-in title; the log-in page's field stays the current password in both modes); and R1's pages
that v1.4.0 filled and EF4 refused: a `Proxy` of `getOwnPropertyDescriptor`, `Reflect.apply`, the `contentWindow` getter
or the creating builtins, or a bound `getOwnPropertyDescriptor`, beside a monitoring agent's timers (the login goes
through, no wrapper sees a value), with `Proxy` creating builtins that spoil the new realm (its `Reflect.apply`, its
value setter, a second frame: refused); a bank-like password step with `new-password` beside "Next" (round 2 fills,
round 1 refuses); and a page with no frame and a replaced `Date.now` (`performance.now` counts the deadline; with both
clocks replaced, refused). The bench's recorded pages and R1's pages were also replayed in Chromium and Camoufox,
outside the repo. Last, a sign-up answered with the site's message that its challenge refused the send (`cap`;
not for a hidden one, another error or the protected-by notice with its links; SR-C: as whole words, never a Polish or
Ukrainian maintenance banner). SR-C's round adds a page with an element named "1" and no frame (the realm is built), a
page that removes the pristine frame (`error`/`page_builtins` at once, nothing sent), getters on `Object.prototype`
named after event dictionary members (never a value) and a read with the cancel mark (`armed` then final). `EF6` adds:
a form whose page script takes the send and does nothing (`nq` and `st`: `no_effect`), posts and keeps the form (a
request: no `nq`), shows an error (no `st`), or posts and empties every field without a word (`rz`: `form_reset`;
not with a message or the fields kept), each in a sign-up and a login; a field a framework empties once after the fill
(refilled once, the whole password sent) or cuts to another length (`value_reset`, nothing sent); a two-step login
whose password step is answered by the identifier step drawn anew, with and without a request (`ls`), and one whose
identifier step is drawn anew at once (`ls` after the login step), beside a logged-in page (no `ls`); a forum's home
page with a "Log In" control and none to log out (`lo`) or with one (no `lo`); and a login whose page patches its form
back and sends it 3 s later (the waiting document: `pw`, not `kept`, not `mv`, so never `asked_again` early).
The fill engine (package `fill`, v1.4) has its own tests against a fake `fill.Driver`: a login and a sign-up over it
(only the caller's tab and the engine's own touched, no value in any argument but the upload's ciphertext, a release
after every upload), a refusal at every step, an upload that never left the driver, the pre-check, the snapshot
parser, the word lists and the login hash's vectors, the page wait that takes a failed snapshot again
(`TestWaitPageRetriesSnapshot`), and every probe reading of a sign-up's watch ending `signed_up`, `signup_unclear` or
a further reading, never `signed_up` beside a challenge on the site's origin without a code, never decided early on
the same document while it shows a password field (but a field of the fill's marked invalid, the site's login form or
the account page), `field_error` for a field of the agent's part marked invalid, `signed_up`/`account` for the
account page, `form_reset` only for a reset form and `no_effect` only at the end for a send nothing answered
(`TestSignupWatchOutcomes`), every probe reading of a login's watch never claiming more than it saw (EF6: `rejected`
never for the login step again or a send nothing answered, `asked_again` only after a move, `done` never beside a
log-in offered without a log-out control, `login_sent` never for the login step drawn anew; `TestLoginWatchHonest`),
and the round's deadline (`TestPageDeadline`, EF4: the arm's `t` is
`UploadWait` plus the login's or the sign-up's result wait, cut near the fill's deadline; the clear comes only once it
and the margin have passed; a `late` slot ends `timeout`/`page_late`, a sign-up's too); the Paseo backend's tests above
run the engine over the Paseo driver (the watch's tables include the challenge rows).
`calm_test.go` holds a whole login with a 4-second fill against the hub's rate limit (no 429), a test that a 429's
`Retry-After` holds the calls (before the fix the same login got four 429s while vault repeated the envelope), and
three logins one right after the other with the default limits (each within 3 s of the approval, each key within
vault's 10 s, at most six calls a login, no 429); `internal/interop` runs the same three logins against the real
module.
