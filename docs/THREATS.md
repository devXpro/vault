# vault threat model

What the vault module, `vaultd` and the Paseo plugin protect, against whom, and what they do not. The wire details
are in [PROTOCOL.md](PROTOCOL.md) (cited as §n). The hub's own threat model (its doors, the identity token, the
deployer, device keys, confirmations) is the family-hub `docs/SECURITY.md`; this file relies on it and does not repeat
it.

## 1. Goal and assumptions

**Goal.** An assistant logs in to a website for a person, and:

1. the model never sees the password (nor the login, except where the site itself shows it after the login);
2. every use is approved on the person's iPhone with Face ID, at the moment the assistant asks;
3. nothing on a Mac or a server can open a stored login without that iPhone;
4. a login goes only to the site it was saved for.

**Assumptions.**

- The person's iPhone runs the genuine Family Hub app, and its Secure Enclave keys require Face ID with the current
  biometry set (C2). The phone is the root of trust.
- TLS to the hub is sound; the person reads what the phone shows before approving.
- `vaultd`'s binary is the one the person installed (signed with a stable identity).
- At the moment of a fill, the Mac (or the server) and the browser are not compromised. Outside that moment they may
  be: §4 says what an attacker then gets.

**Assets.** The values of a login (login, password); the session a login creates; metadata (which sites a person
uses, when, from which receiver); availability (being able to log in at all).

## 2. What each part sees

| Part | Sees | Never sees |
|---|---|---|
| Assistant (the model and its client) | the aliases of logins already used with a receiver, receiver names and online state, request ids, codes, outcome words, the page after login | a login or password value; whether an alias it does not know exists; capabilities, tickets, keys |
| Paseo plugin | `vaultd`'s status (names, fingerprints, error codes), the pairing code while passing it on | values, capabilities, keys, envelopes |
| Hub | the vault module's tool calls and answers, outbox items (titles, bodies, codes), bundles and envelopes **as ciphertext**, the phone's decisions, the receiver API's encrypted traffic metadata (it forwards it) | values: bundles are sealed to the phone, envelopes to a short-lived key held by `vaultd` |
| Push relay, Apple | sealed push payloads (hub docs/PUSH.md) | anything of vault |
| `vault` module | aliases, sites, hints, which receiver used which login when, receiver public keys and fingerprints, capability and ticket **hashes**, bundles and envelopes as ciphertext | values; capabilities; tickets; any private key |
| `vaultd` | its identity key and capability; the values of **one** login for the seconds of its fill; the tab's URL; the pinned device keys | records at rest; any other login |
| Paseo daemon | the fill script's text (origins and a one-time file key, no values), the path of the drop file, the tab | the values (they travel in the file) |
| Browser and the login page | the values while the form is filled and sent; then the session | other logins |
| Phone | everything of the person's own records (after Face ID) | — |
| Other programs of the owner's macOS user | the Keychain item only through the system's prompt; the drop file for well under a second, encrypted | the file key (it is in a Paseo call, not on disk) |

## 3. During a login and between logins

- **During a login** (from the phone's approval to `vaultd`'s wipe, at most about a minute, the fill itself 30 s
  at most): the opened values exist on the phone, inside `vaultd`, and in the page. A compromised browser, a compromised
  Paseo daemon, or a compromised Mac session at that moment gets **that one site's login and password and the session**.
- **After a login**: the browser holds the site's session. R2: agents log out of the site when they are done (the
  `done` sentence says so); until then the session is as exposed as any logged-in tab.
- **Between logins**: nothing that opens a login exists outside the phone. Bundles are sealed to the phone; envelopes
  exist only between an approval and a fill and are sealed to a key that lives in `vaultd`'s memory for one request
  and is destroyed after use. A Mac or server taken over between logins finds no password to read; it can wait for the
  next approved login to that receiver (§4.6).

## 4. Threats and answers

### 4.1 Prompt injection from web pages

A page tells the agent to log in somewhere, to read the password, or to send it elsewhere.

- The agent never has the password: it travels phone → `vaultd` → page, never through a tool answer.
- A login is filled only on the record's own origins, checked by `vaultd` before and **inside the page at the moment of
  filling**, for the document holding the fields and for the top-level page (§4.4 of the protocol, §9.6). A page on
  another origin gets nothing (`wrong_site`), whatever the agent was told.
- Every login needs the person's Face ID, with the site, the receiver and a code they can compare with the chat.
- `vault_*` tool descriptions tell the model never to ask for passwords in chat and never to read password fields.
- Answers of vault never carry page text; `vault_wait` statuses are fixed sentences.

Not covered: an injected agent that is logged in can act in that session (that is what the login was for). Keep the
person's approval meaningful: a login for a task the person did not ask for should be declined.

### 4.2 A misled agent trying to read the values from the tab

The agent can run JavaScript in its own tab (`browser_evaluate`) and read files in its workspace.

- **Traps set in advance** (a script that listens to input events or wraps the value setter): `vaultd` starts each fill
  by loading the tab's URL afresh, which drops every script injected before (§9.6 step 2). Setting a new trap between
  that load and the fill needs timing the model cannot observe; an agent with a shell running a tight loop against the
  Paseo endpoint is a compromised Mac session (§4.10), not a model.
- **Reading the fields afterwards**: the page script sends the form at once; a password field still present after
  sending is cleared (`rejected`); on any failure the fields set are cleared.
- **The drop file**: it lives in the agent's workspace (Paseo's rule for uploads), `0600`, under a `.gitignore` of `*`,
  and holds AES-GCM ciphertext; its key is only in the fill script sent to Paseo. It is deleted as soon as the page
  reports that it has read it (at most 3 s, and in a `finally` either way). A concurrent `git add -A` or backup would
  capture ciphertext only; a crash that leaves the file leaves ciphertext only. The input it is uploaded into has a
  random label per round, so a page cannot plant a decoy input with the expected name.
- **Snapshots of a filled field.** Paseo's accessibility snapshot **can** show an input's value: for an input that has
  no label, no `aria-label`, `aria-labelledby`, `title` or placeholder, the snapshot script uses the element's value as
  its accessible name, password inputs included (`nameFor()` in Paseo's browser-automation snapshot script). A filled,
  unlabelled password field would then appear as `textbox "<password>"` in any agent's snapshot. What `vaultd` does:
  its page function gives **every field it fills** an `aria-label` (`Login`, `Password`) before it sets the value, so
  those fields show a label and not their value; password fields still present after the send are cleared; the fill and
  the send happen in one page event. **Residual risk:** fields that the site itself owns or fills (a copy of the
  password the page script writes into another field, a confirmation field) are not under `vaultd`'s control; if one of
  them has no label, placeholder or title, a snapshot taken before the form is submitted could show its value, until
  the page navigates away. The window is the time between the fill and the send. Proposed upstream fix: Paseo should
  never use a password input's value as its name. The live leak check (PROTOCOL §13) looks at a snapshot taken right
  after a fill.

Not covered: the login name may appear on the logged-in page, and the model then sees it.

### 4.3 Approval fatigue

Every use asks the phone (R4), so people learn to tap "Approve".

- The phone shows the request's code; the chat shows the same code. A request the person did not start has a code they
  never saw.
- The phone shows the site from the record itself (`expect`, H4) and the receiver's pinned name, not text the
  assistant chose.
- First use of a login with a receiver needs an explicit pick on the screen, then the approval (§7.3); a new receiver
  needs the separate trust step with its fingerprint (H6).
- Limits: 3 open requests and 20 requests in 10 minutes per person; one per tab.
- A denial makes the agent's answer say "Do not ask again unless the owner tells you to."

Residual: a person who approves without reading can approve a login an injected agent asked for. The harm stays
bounded by 4.1: the right site, that person's own tab.

### 4.4 A lying vault (a compromised or malicious module)

vault holds metadata and ciphertext. It can:

- **learn** which sites the person uses and when (metadata; accepted);
- **refuse service** or lie to assistants about statuses (availability; accepted);
- **spam** the phone with confirmations (the hub's confirm limits cap it; the person can switch the module off);
- **swap records**: ask the phone to re-seal record B while the assistant asked for A. The envelope then holds B's site,
  and `vaultd` fills it only on B's origins; the phone shows B's verified site. No value leaves its site.
- **pair a receiver of its own** and ask the phone to re-seal to it: the phone asks "Trust receiver X, key …?" (H6)
  with a fingerprint the person never saw printed by their own `vaultd`. This is the one decision that protects every
  later login: **trust a receiver only right after pairing it yourself, and only when the fingerprints match**.
- **name the wrong hub** in the pair answer: `vaultd` binds statements and envelopes to what the answer says (and
  refuses an answer whose `hub` is not a plain https URL); a wrong string makes the phone refuse the statement
  (`receiver_key`), so logins fail closed. It cannot make a value reach anyone else.
- **replay** a receiver's old key statement: statements carry `not_after` and the request id (H5); an expired one is
  refused by the phone; a live one belongs to the real `vaultd`, which opens an envelope only for the request it made
  that key for, and destroys the key after one use.
- **seal an envelope of its own** to a receiver's short-lived public key (it is public) with values it chose, to log the
  agent into an account it controls on the site the agent visits. `vaultd` refuses an envelope not signed by a pinned
  device key (H11, §9.5). The first envelope after pairing pins the device key (trust on first use); a lying vault
  that forges exactly that one is detected at the next real envelope (`envelope_invalid`, the refused fingerprint shown
  in `vaultd status`).
- **change the target** in the context to another tab of the same Paseo: `vaultd` checks that the tab belongs to the
  named agent (in the workspace Paseo reports for that agent) and is on the record's origin; the harm is a login in
  another tab of the same person.

It cannot open a bundle or an envelope, so it cannot get a password.

### 4.5 A lying hub

Everything of 4.4, plus:

- It could forge a phone's decision: it gets no envelope that opens (envelopes are made on the phone), and forged
  envelopes fail the device signature (H11).
- It serves the web app's code, which could read a value typed into a web form. R5: logins are added from the iPhone
  app only (H2), which is not served by the hub.
- It could register a fake device key for the person: the app seals bundles to its own Secure Enclave key, never to a
  key the hub names, so new records are not redirected. A confirm routed to the fake device gets no envelope that the
  receiver accepts (H11, pinned device keys).

### 4.6 Stolen capability, identity key or ticket

| Stolen | Gives |
|---|---|
| capability alone (e.g. from a logged request body) | nothing: every call also needs the identity key's signature; a correct capability with a wrong signature trips the wire (§8.9) and revokes the receiver |
| identity key alone | nothing: every call also needs the capability |
| both (the Keychain item read on a compromised Mac session) | the attacker can poll and publish keys, and receives envelopes **only for logins the person approves to that receiver**. If the real `vaultd` runs too, the second key for one request trips the wire (§8.9) and revokes the receiver. The person revokes the receiver on the vault screen. |
| the re-pair ticket (memory mode) | only a request to the person's phone to re-pair, at a moment they did not expect; if the real receiver calls vault while that re-pair is pending it trips the wire; a denied or expired re-pair revokes the receiver (§8.7) |
| the hash of a revoked receiver's capability (kept 30 days, §8.8) | nothing: it is SHA-256 of 256 random bits, and it only lets vault answer `revoked` to a call that has the capability and the signature |

A capability in a logged request body is a logging failure; none of the code logs one (4.16).

The identity key and the capability are in a Keychain item that only `vaultd` may read without the system's prompt
(§9.1). A process of the same user that can make the user approve that prompt, or that runs as the user with code
injection into `vaultd`, is a compromised Mac session.

### 4.7 Cloned receivers

The tripwire (§8.9) revokes a receiver and alerts the person when two copies show: two different short-lived keys for
one request, a correct capability with a wrong signature, a call from a superseded generation, or a call of the
old generation while its re-pair is pending. A quick restart of the one real receiver never trips it (the old process
is gone and calls nothing); a clone started while the original runs does, because the original polls again while the
re-pair waits. A copy that stays silent until the real one stops is not caught until it acts; it still gets only logins
the person approves to that receiver.

### 4.8 Lost or stolen phone

- The records are sealed to that phone's Secure Enclave key, which needs Face ID with the current biometry set: a thief
  cannot approve or open anything.
- The person removes the device in the hub; vault's confirms then report "no device can confirm" (H10).
- The logins are not recoverable without the phone. That is intended: the person adds them again from a password
  manager (AutoFill), on the new phone.

### 4.9 Lost or stolen Mac

- The Keychain item is in the login keychain, protected by the user's password and FileVault.
- The person revokes the Mac's receiver on the vault screen; it then gets nothing.
- No password is stored on the Mac.

### 4.10 A compromised Mac session at fill time

The Paseo daemon's agent endpoint is open to local programs without a password (R2, deferred). A program running as
the owner can drive any Paseo tab, read the DOM while `vaultd` fills, or read `vaultd`'s memory. It gets the login being
filled and the session. Accepted residual risk; the defence is not having one, and logging out after use.

### 4.11 A compromised or hostile login page

The page receives the values by design. Third-party scripts on the login page can read the password field, as they can
for a person typing it. Out of scope.

### 4.12 Replays

- Receiver calls: timestamp ±120 s and a nonce remembered 5 minutes per receiver (§8.1); `poll` is limited to 30 a minute,
`key` and `report` to 10, so a replay or a flood is cut off (§8.8).
- Envelopes: each opens only with a one-request key that is destroyed after the first open.
- Key statements: bound to the request id and `not_after` (H5).
- Pairing codes and tickets: single use; a used ticket is replaced at every re-pair.
- Confirms and results: the hub's ids and signed decisions (C2); vault ignores a result for a closed request.

### 4.13 Pairing code theft and guessing

The code is 50 bits, valid 10 minutes, single use, one per person at a time. Wrong codes across the module pause
pairing for 15 minutes after 20 failures in an hour. A code seen over the shoulder and used first pairs the attacker's
receiver: it then shows on the vault screen, and the phone asks to trust its fingerprint at its first use, which the
person declines because it is not the fingerprint their `vaultd` printed.

### 4.14 Wrong-target fills

The target comes from the assistant (the plugin's `vault_target` tool only composes the string and checks nothing). `vaultd`
checks that the tab belongs to the named Paseo agent, and the origins; a tab that is not the agent's, or is gone, ends
as `target_gone`. An agent that names another agent's tab of the same person can at most log that tab in to the
approved site.

### 4.15 Existence oracles

`vault_login` and `vault_reveal` answer the same, with the same timing, whether an alias or a site exists. An unknown
alias goes to the person's phone as a pick; nothing comes back to the assistant but `waiting`, then `denied` or
`expired` or the outcome of the login the person chose. `vault_aliases` lists only logins already used with that
receiver.

### 4.16 Leaks through logs, files and memory

- No value, capability, ticket, pairing code, private key, envelope, file content, page URL or origin in any log of
  vault, `vaultd` or the plugin (§9.8). Report details are fixed codes.
- `vaultd` writes no value to disk; the drop file holds ciphertext (4.2).
- Memory: values are kept as byte slices and overwritten after use. Go may still leave copies (decoder buffers, the
  garbage collector) until the memory is reused, and JavaScript strings in the page cannot be wiped. A memory dump of
  `vaultd` or the browser shortly after a fill can hold that login: covered by 4.10's assumption.
- The tests run whole logins with marker values (fake credentials) and look for them in every log line, every body sent
  to vault, every Paseo tool argument, the status and every file left behind (`TestNoLeak`, and the log checks of the
  module's core tests); the live leak check (PROTOCOL §13) repeats it on the real system.

### 4.17 The server receiver (stage 4)

`vaultd` runs as an extra process of the browser module, memory only; `/data` is shared with the browser module's
other containers. It writes only the hub address, its name, its receiver id and the re-pair ticket there; none of it
opens anything (4.6). After a restart the person approves a re-pair on the phone. The browser module sees the values at
fill time, like the browser on the Mac.

### 4.18 Denial of service

Anyone who can reach the hub can spend the public sub-path's limits (per address, and per module) or pause pairing with
wrong codes. Logins then fail closed (`receiver_offline`, pairing refused). Accepted: no value is exposed.

## 5. Not covered (accepted)

- A compromised browser, Paseo daemon, Mac session or server at the moment of a fill: that site's login and session.
- The session after a login, until the agent logs out.
- A person who approves a request they did not start, or trusts a receiver fingerprint they did not check.
- Cross-origin login iframes in the Paseo browser (filled by the stage-4 server browser only).
- Metadata in vault: which sites, which receiver, when.
- Sites that need a one-time code: the person gives it (no seed is stored).
