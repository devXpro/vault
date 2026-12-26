# vault threat model

What the vault module, `vaultd` and the Paseo plugin protect, against whom, and what they do not. The wire details
are in [PROTOCOL.md](PROTOCOL.md) (cited as §n). The hub's own threat model (its doors, the identity token, the
deployer, device keys, confirmations) is the family-hub `docs/SECURITY.md`; this file relies on it and does not repeat
it. Ids like C1, H1, M2 or L3 name the findings of the SR2 security review that the text answers; "SR3 H1" and the
like name those of the SR3 review (pairing v2, the hand-over).

## 1. Goal and assumptions

**Goal.** An assistant logs in to a website for a person, and:

1. the model never sees the password (nor the login, except where the site itself shows it after the login);
2. every use is approved on the person's iPhone with Face ID, at the moment the assistant asks;
3. nothing on a Mac or a server can open a stored login without that iPhone;
4. a login goes only to the site it was saved for.

**What goal 1 means for Paseo agents.** Goal 1 holds against a model that can only use browser tools and vault's
tools: it is misled by pages, careless with what it reads, or told to try. It does **not** hold against an agent that
runs code on the Mac. Paseo's coding agents (Claude Code, Codex and the like) have a shell: an injected one can start
a program that drives the Paseo endpoint, edits `vaultd`'s LaunchAgent or talks to its control socket, and such a
program takes the login and password of **every login the person approves for that agent** (4.19). vault protects
against accidental exposure (a model reading a field, a transcript, a snapshot, a log, a file) and against **any use
without the person's approval**; it cannot protect the one login the person approves from a malicious program running
as the person. Approve logins for agents with a shell only for tasks you started yourself.

Even for an agent with browser tools only, goal 1 has one limit since v1.1 (SR3 M1, 4.2): after `done`,
`needs_code`, `login_sent` or `captcha` (v1.4) the agent continues in the tab that held the values. Its fields are emptied, but a site
that keeps the password in page memory (a single-page app's store or form model) still has it there, and the agent
can read that memory with `browser_evaluate`. For such sites goal 1 holds until the login is handed over, not after.

**Assumptions.**

- The person's iPhone runs the genuine Family Hub app, and its Secure Enclave keys require Face ID with the current
  biometry set (C2). The phone is the root of trust.
- TLS to the hub is sound; the person reads what the phone shows before approving.
- `vaultd`'s binary is the one the person installed, signed with a Developer ID identity and the hardened runtime
  (`make sign`, VAULTD.md): no debugger attaches and no `DYLD_INSERT_LIBRARIES` loads into it. An unsigned or ad-hoc
  build gives up that protection (4.19).
- At the moment of a fill, the Mac (or the server) and the browser are not compromised. Outside that moment they may
  be: §4 says what an attacker then gets.

**Assets.** The values of a login (login, password); the session a login creates; metadata (which sites a person
uses, when, from which receiver); availability (being able to log in at all).

## 2. What each part sees

| Part | Sees | Never sees |
|---|---|---|
| Assistant (the model and its client) | the aliases of logins already used with a receiver (`known`, only for `vault_aliases`), the tab it was handed after a login (`tab`), receiver names and online state, request ids, codes, outcome words, the page after login; for a sign-up (v1.4) the login it gave and, once the person approved, the new login's alias | a login or password value of the person's records; a sign-up's password; whether an alias or a site exists (but see 4.15 for `needs_name` and the time to `expired`); capabilities, tickets, keys |
| Paseo plugin | `vaultd`'s status (names, fingerprints, error codes), the pairing code and its QR (a public key's fingerprint), the targets its `vault_target` tool makes and the agents' titles | values, capabilities, keys, envelopes |
| Hub | the vault module's tool calls and answers, outbox items (titles, bodies, codes), bundles and envelopes **as ciphertext**, the phone's decisions, the receiver API's bodies as it forwards them, with each receiver's capability in clear (4.6); a sign-up's login in clear (the tool call, `key_needed`, the mint item: the assistant's own input, 4.20; the tool call and the poll answers that carry `key_needed` also cross the hub's TLS front, Cloudflare); the bundles an export hands the app (4.21) | values: bundles are sealed to the phone, envelopes to a short-lived key held by `vaultd`; a sign-up's password |
| Push relay, Apple | sealed push payloads (hub docs/PUSH.md) | anything of vault |
| `vault` module | aliases, sites, hints, which receiver used which login when, receiver public keys and fingerprints, capability and ticket **hashes**, bundles and envelopes as ciphertext; a new receiver's capability and ticket in clear from its pairing until the receiver fetched them (it makes them; at rest only in the sealed person state, PROTOCOL §8.3) | values; any private key |
| `vaultd` | its identity key and capability; the values of **one** login for the seconds of its fill; the record's login page and the agent tab's URL; the pinned device keys; the targets agents made with `vault_target`; owner access to Paseo through its owner socket during a fill (4.19) | records at rest; any other login |
| Paseo daemon | the fill script's text (origins and a one-time file key, no values), the path of the drop file, the tab `vaultd` opens for the fill | the values (they travel in the file) |
| Browser and the login page | the values while the form is filled and sent; then the session | other logins |
| Phone | everything of the person's own records (after Face ID); a sign-up's password, which it makes and never shows | — |
| Other programs of the owner's macOS user | the Keychain item only through the system's prompt (an item another program could read is never used, 4.6); the drop file for well under a second, encrypted | the file key (it is in a Paseo call, not on disk) |

## 3. During a login and between logins

- **During a login** (from the phone's approval to `vaultd`'s wipe, at most about a minute, the fill itself 45 s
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

The agent can run JavaScript in its own tab (`browser_evaluate`, in the page's main world), open windows from it, and
read files in its workspace.

- **The fill never happens in the agent's tab.** `vaultd` opens a tab of its own for each fill (`browser_new_tab` as
  the agent, at the record's login page when the record names one, else the agent tab's page), fills and watches
  there and empties what it filled. After `done`, `needs_code`, `login_sent` or `captcha` (v1.4: a challenge that
  waits for a person, solved where it shows) it hands that tab to the agent and
  closes the agent's login tab, so that a site that keeps its session in one tab (a bank) is not reloaded away from
  it; after every other outcome it closes its own tab and leaves the agent's (§9.6). A tab created by automation has no `opener`, and no window of the agent's pages
  holds a reference to it, so a script the agent planted earlier (a listener, a wrapped value setter, a popup watching
  `window.opener`, SR2 C1) cannot reach the fill. Earlier versions reloaded the agent's own tab instead; that does
  **not** drop such traps (a same-origin popup keeps `opener` across the reload). A sign-up (v1.4) is the one
  exception: it fills in the agent's own tab, with the residual 4.20 states.
- **Where the form goes.** Before it sends, and again in a `submit` listener on the window that runs after the page's
  own handlers, the page function checks the form's destination (the submitter's `formaction`, else the form's
  `action`, read through the prototypes' getters so that a field named `action` cannot stand in) and refuses
  (`wrong_site`, detail `form_action`) unless it is on the record's origins; a submission the page does not take over
  itself must be a POST (`no_login_form`, detail `form_method`: a GET would put the password in the URL). A
  submission the page handles in its own script (`fetch`) goes where that script sends it: the site's own code, not
  checkable from outside. A site that moves to another origin after the password went out is reported as `done` with
  the detail `left_origin`, which the person's screen shows ("logged in, then another site").
- **Page builtins.** The page function takes the builtins it uses when it is armed, before any value exists in the
  page: `crypto.subtle`, `JSON.parse`, `TextDecoder` and `TextDecoder.prototype.decode`, `atob`,
  `String.prototype.charCodeAt` and `Uint8Array` (base64 decoding), the value getter and setter, `dispatchEvent`, the
  event constructors and the event getters it reads, `click`, `focus`, `blur`, `setTimeout`, the attribute methods,
  the form getters, `URL` and its `origin` getter, `checkValidity`, `requestSubmit`,
  `Reflect.apply`, `Object.getOwnPropertyDescriptor`, `DataTransfer` with its `setData` (the paste's clipboard
  data: a value goes in there), and `Date.now` (the round's deadline, v1.4 EF4; the page's `performance.now` when
  there is no pristine realm and `Date.now` is replaced, EF5). It calls them only through the `Reflect.apply` it took
  (the pristine realm's when the page's prints another text, EF5), so a replacement made **after** the arm
  (`Function.prototype.call`, a prototype's method or setter, a global) is never called with a value. `clear.js`,
  which runs after the fill, calls the value getter and
  setter through `.call`: a replaced `Function.prototype.call` there receives the field and the empty string, never a
  value as an argument, and a script that can replace it can read the field directly anyway (the residual below). The
  origin checks are plain loops, not page methods, and the check itself uses no page method it has not checked.
  **The judge (v1.1.8).** A
  page's own `Function.prototype.toString` is no judge: error-monitoring SDKs replace it so that their wrappers (of
  `addEventListener`, `removeEventListener`, `setTimeout`) print the originals' native text, which hid them from the
  check, and the same trick would hide a hook on the value path. The page function therefore creates a hidden
  `about:blank` iframe in the form document, in the same task (no page script runs in between but the builtins it is
  made with and its own `load` event, below), and judges every builtin with that fresh realm's `toString`, called
  through the frame's own `Reflect.apply`. It trusts the frame only when it is proven off the frame's own window (v1.4,
  EF5): that window is the one new child of the form window at an index below the window's real number of children
  (there an index is the child's `WindowProxy`, which no script can redefine), read up to the first value that is not
  a window (SR-C M1: past the real children `window[i]` is an ordinary lookup through the window's prototype chain,
  which the page controls, so an element with `id="1"` used to count as a second new child and left an ordinary page
  without a realm; the read that ends the list may run a getter the page put there, the one page function the proof
  can meet); the page's `contentWindow` getter is never called, since a consent manager the bench met wraps it to put
  its own wrappers into every new realm. Its `frameElement` is the
  element just made, its `parent` the form window, its `Function` not the form window's, its document an empty
  `about:blank` without frames, all read off that window. The page's builtins it was made through must be native by
  that judge, as in v1.4.0: `createElement` and `appendChild`; when the page wrapped those (v1.4, EF4: a consent manager
  that blocks scripts and frames until consent wraps every way to make or add an element it knows of, and the page was
  refused whole, the bench's F19) a second frame parsed into place with `insertAdjacentHTML` and the `lastElementChild`
  getter; when those are wrapped too (EF5: a newer consent manager wraps the parser's ways as well) a third frame made
  with `createElement` and surrounded by a range collapsed at the end of the root (`createRange`,
  `selectNodeContents`, `collapse`, `surroundContents`); and every time `Reflect.apply` and
  `getOwnPropertyDescriptor`, which every call and lookup went through until then. A frame that does not count is
  removed before the next way; a page that wraps every way gives no realm. Otherwise the page's `toString` judges,
  exactly as before v1.1.8. With a realm, when the page's `Reflect.apply` or `getOwnPropertyDescriptor` prints another
  text than the frame's own (a `Proxy`, a bound function), every later call and lookup goes through the frame's (EF5),
  so no function of the page, a `Proxy` included, is called with a value (until EF5 such a `Proxy` left no realm and
  was called with every value). **Without a realm** (a page whose own functions wrap every way to make the frame) the
  page's `toString` judges, as in v1.4.0, and a `Proxy` or a bound function prints native code without a name and
  passes: one on the value path (`Reflect.apply`, `TextDecoder.prototype.decode`, `JSON.parse`, the value setter,
  `setData`, or the intrinsic promise's `constructor` and `then`) is still called with the key, the plain text and
  the values, as in v1.4.0 (SR-C L1). The exposure is the record's own password to its own site's page, which gets it
  with the form anyway, except where the page function refuses after the decryption (a page that turned into a
  sign-up form in login mode; `login_mismatch` or `password_rules` in sign-up mode): there such a `Proxy` sees the
  plain text although nothing is filled, still only its own site (SR-D I6). A check that the judged text names its
  function would close it, but it would also refuse pages v1.4.0 filled, so there is none. It marks
  the frame with the frame's own `setAttribute` (v1.4: with the page's, which is on no value path, a shop's
  script-address rewriter kept the realm from being built and had the whole page refused, the bench's F7).
  **Why EF5's terms are as strong as EF4's.** EF4 also asked the builtins the frame is made through to print the same
  text as the frame's own, which a `Proxy` or a bound function does not (they print no name): a page with such a hook
  there (an anti-fraud kit's) and an ordinary timer wrapper, which v1.4.0 filled, was refused whole (R1's R-b). That
  test stopped no page that fakes a realm: a page that knows this code tampers with the new realm from a capturing
  `load` listener, which every insertion of the frame runs synchronously before the frame is read (EF4's own
  residual), or with a plain hook on a builtin it knows the second or third way uses; and a hook that does not know
  this code has no reason to touch a realm. What a `Proxy` there can do is what that listener can do, so accepting it
  gives a page no capability it lacked, while EF5's proof of the frame itself calls no page function (EF4 called the
  `contentWindow` getter, which a page can fake, and judged the page's `Reflect.apply` through itself). A function
  of the page there (a wrapper that announces itself, as the consent managers' do, which do patch new frames) still
  refuses that way, as in v1.4.0. A frame whose realm a creating builtin spoiled is refused when the spoiling shows:
  its `Reflect.apply` or `toString` not native by itself, a second new child, or a builtin of the table not native by
  its judge (`pagetest`: a `Proxy` of each creating builtin that replaces the new realm's `Reflect.apply` or its value
  setter, or adds a second frame: refused).
  **The pristine builtins (v1.4).** Every builtin the page replaced (not native by the judge, or printing another
  text than its pristine counterpart: a wrapper, a `Proxy`, a bound function) is taken from the pristine realm and
  called on the page's objects (the browser's methods and accessors check their receiver's interface, not its realm),
  **the value path's too**: `Reflect.apply` and the descriptor and prototype lookups, `crypto.subtle`, `JSON.parse`,
  `TextDecoder`, `atob`, `charCodeAt`, `Uint8Array`, `InputEvent`, `dispatchEvent`, the value setter and getter, the
  paste's `DataTransfer` and `setData`, and in sign-up mode `RegExp` and `exec`. No wrapper of the page is called by the
  fill, with a value or without; the init dictionaries of the paste imitation's events and the decryption's parameters
  have no prototype (SR-C I1: the browser reads every member of a dictionary's type, inherited ones too, so until then
  a getter the page put on `Object.prototype` under a member's name the fill leaves out ran with the value in hand). Until v1.4 a value-path builtin that was not native refused the fill
  (`backend_unavailable`, detail `page_builtins`): a site's own tracking script that wraps the value setter once its
  cookie banner is accepted made every fill on that site impossible (the bench's F1), while a `Proxy` around a
  value-path builtin passed as native and was called with the value. The refusal stays where no pristine builtin can
  stand in: without a trusted pristine realm (a replaced value-path builtin refuses, judged by the page's `toString`
  as before v1.1.8), and for `HTMLButtonElement` (an `instanceof` test). A page that removes the frame while
  anything of it serves (an iframe blocker) gets no fill: the change handler stops at its next check (before the
  decryption, before each field, before the send), empties what it filled and reports `page_builtins`, nothing sent
  (SR-C L3: until then the frame's timer never fired, the fill stalled at its first pause and `vaultd` kept the
  sign-up's record as if the form had gone out); every timer runs on the form window, which a removed frame's
  `setTimeout` still serves. The stop is conservative, not forced (SR-D I4): in Chromium a removed frame's other
  builtins (its crypto, the value setter, its event constructors) still work, a removed frame's `importKey` promise
  settles, and the check watches the frame element, not its realm (a frame removed and put back reads connected again,
  with a new realm, and the fill goes on with the old one's builtins, which still work); it refuses where the fill
  could have gone on, and nothing stalls either way. The optional ones (`DataTransfer`,
  `setData`, `ClipboardEvent`, `getRandomValues`) never refuse: without a realm to take them from, a replaced one is
  left out (no paste event, a fixed pause). **The awaits (v1.4, EF1b).** The key and the decrypted bytes each pass an
  `await`, and the fill's pauses are awaited too. Until EF1b the page's `Promise` and its promises' `then` had to be
  native, which refused every zone.js page (every Angular app: zone.js replaces the global `Promise` with its own,
  patches the native `then` and wraps the timers and listeners). What that guarded: a page that replaced `Promise` or
  `then` to catch a value as it flows through the engine's own code. On the paths the fill now takes that cannot
  happen: an `await` of a promise of the page function's own realm whose prototype's `constructor` is that realm's
  intrinsic `Promise` reads that one data property and goes on inside the engine (ECMAScript's PromiseResolve, then
  PerformPromiseThen): it never looks up `then` and never calls the global `Promise`, whatever they are. So the fill
  makes its pauses with the intrinsic `Promise` (taken at the arm as the intrinsic prototype's `constructor`: native,
  owning that prototype and printing the pristine `Promise`'s text, so that a `Proxy` or a bound function there is
  refused `tampered`), runs their timers and its listeners through the builtins chosen above (zone.js's wrappers are
  replaced by the pristine realm's), takes the key and the plain text from the page function's own realm's
  `crypto.subtle` (its promises are that realm's, also when the form is in a frame), and right before each of those
  two `await`s checks the promise in hand, in the same task: no own `constructor` or `then`, and either of the
  function's realm with the intrinsic still its prototype's `constructor` as a data property, or of another realm (a
  page that swapped the `crypto` object, a browser that makes the promise elsewhere) with that realm's native
  `constructor` and `then` as data properties, which the `await` then calls; else the slot says `error`, detail
  `page_builtins`, and neither value has passed an `await`. The page's `Promise`, its `then` and its timers are on no
  path that carries a value or the key (`pagetest`: a zone-style page, the global `Promise` replaced, the native
  `then` patched, `setTimeout` and the listener methods wrapped, a `toString` that prints them native; a login, a
  sign-up and a login in a frame go through and no wrapper ever sees a value, the plain text or the key; a `Proxy` as
  the intrinsic's `constructor`, at the arm or set by an agent after it, is refused). Without a trusted pristine
  realm the intrinsic prototype's `then` must be native too, judged by the page's `toString` as before v1.1.8.
  **Why bypassing is as safe as refusing.** Neither hands the hook a value;
  what a page can read anyway is the same in both: the paste the fill imitates carries the value in its events
  (`paste`, `beforeinput`, `input`) and the field holds it until it is emptied, so a listener or a poll sees it on any
  page, hook or not (in `vaultd`'s tab that is the site's own code, which receives the password anyway; in the agent's
  tab, 4.20's residual). What the refusal added was a tripwire: a page that hooked a builtin **and** listened was
  refused whole; now its hook is bypassed and its listener hears the paste, as on a page that only listens. **What it
  does not see.** The promises of the key and of the decrypted bytes are resolved with them, and resolving a promise
  with an object looks up `then` on that object's prototypes (a promise resolves a thenable; the promise's own `then`
  is another matter, above), so a getter on `Object.prototype.then`, set before the arm or by an agent in `vaultd`'s tab
  between the arm and the decryption, is handed the key object (which decrypts the drop file a `change` listener can
  read) and the decrypted bytes: the values a moment before they reach the fields, and in the rounds the page
  function refuses after the decryption (a page that turned into a sign-up form, `login_mismatch`, `password_rules`)
  values that are never filled. Not a replaced builtin and not a new class: a script in the tab at that moment reads
  the fields as well (the timing note below). A page that knows this code can still fake the frame (hook the creating
  builtins, plant a tampered child at an index, or tamper with the new realm from a capturing `load` listener:
  Chromium and Firefox fire an inserted about:blank frame's `load` synchronously, before the page function reads the
  realm, by each of the three ways (SR-C I5, checked in Camoufox); or, SR-C M1, keep
  the frame out of the document with a `documentElement` getter and hand out a forged window, an object whose own
  `window` is itself, from an index getter on the window's prototype chain) as it could
  replace `toString` before; a faked realm now lends its own builtins to the fill where before it only lied about
  the page's, the same capability. What is and is not possible
  in the main world: a script that ran in the page before can replace anything there, including
  `Function.prototype.toString` that the check relies on, so the check is **a speed bump against a page that knows
  this code**, not a barrier: it stops naive hooks (SR4 M4: a wrapped `TextDecoder.prototype.decode` and the value
  setter, bypassed since v1.4; a `Promise.prototype.constructor` getter and an always-true `Array.prototype.includes`,
  refused; all covered by `pagetest`). In
  `vaultd`'s own tab the scripts that ran before are the site's own (and whatever the site loads from its storage);
  the site receives the password anyway. An isolated world (a browser extension, or Playwright's utility world) is the
  structural answer; Paseo's tools offer only the main world, so it waits for the stage-4 server browser.
- **A pop-up login and search boxes (v1.1.4).** When its tab shows no fillable field, `vaultd` may click one login
  control of the allowed site to open its login pop-up, before any value exists in the page (the opener reads and
  writes no field value); never a link or a form submit to another origin, and never when several candidates exist
  (`no_login_form`, PROTOCOL §9.6). Search fields (`type=search`, `role=search`, a search form, or a name, id,
  placeholder or label that reads as search) are never taken for the login field and never filled.
- **What stays in the page afterwards.** The fill imitates a Cmd+V paste the way a password manager pastes a value:
  pointer `MouseEvent`s into the field, focus, the `Meta`/`v` key chord, the value through the native setter, a `paste`
  `ClipboardEvent` and an `insertFromPaste` input event, change, blur, with short random pauses between (a real bank
  silently bounced the old inline shape back to the login step). A site's controlled inputs take the value, and no
  **key** event carries a character of a value: the only keys are `Meta` and `v`, the paste chord. The `paste` and
  `input` events **do** carry the value, as any real paste does — so in `vaultd`'s own tab the value is now present in
  those events too, not only in the field. This does not widen the trust boundary (the site is the legitimate recipient
  and already receives the value); it is called out for honesty. After **every** outcome (`done`, `needs_code`, `rejected` and every failure
  after the hand-over) `vaultd` empties, in its tab and its same-origin frames, every field it filled (a random
  attribute marks them, and copies a page makes with `cloneNode` carry it), every password input (hidden and disabled
  ones included) and every hidden input whose name says it holds a password (SR2 H1); a field the page fills again
  right after (a framework restoring its state) is emptied once more without events. From the same fields, empty ones
  included, it removes the copies a page keeps in attributes: the `value` attribute (React mirrors a controlled input's
  value there) and every `data-*` attribute but the mark (input-mask helpers keep the previous value there); the page
  function's own wipe and its `pagehide` emptying do the same. The page function already strips those copies right
  after its click (they are never submitted), and after a native POST it lets through it empties the filled fields at
  once (the browser built the form's entry list during the click), without events since v1.4 (EF2: the page's
  validators would read them as the person's and mark the fields invalid while the next page loads, which a receiver
  reading that document took for the site's answer), so a classic login's waiting document holds no value while the
  site answers; the page's own state is not told (page memory, below). **The strip holds at the hand-over, not after:** a framework that re-renders later (a
  `disabled={submitting}` that flips when the request completes) can write the value back into the field and its
  `value` attribute from page memory (below). Then it closes the tab, except
  after `done`, `needs_code`, `login_sent` and `captcha`: the tab stays open, emptied, and the agent gets it (D4). **The agent now drives the
  page that held the values** (SR3 M1), its JavaScript realm and its history included:
  - **Page memory.** A single-page app may keep the values in memory (a store, a closure, a form model, a component's
    state) where no field-clearing reaches, and an agent misled into one `browser_evaluate` that walks it gets them.
    Many sites send the password again with a one-time code, so after `needs_code` this is the common case. Accepted:
    the same class as SR2 H2 (4.19), the agent is the one the person approved the login for and holds the site's
    session from then on anyway; the password is worth more than the session (it outlives a logout and could end up
    in the agent's transcript), which is why goal 1 says so (§1). Sites that keep the session in one tab (a bank) are
    the reason the tab is handed over rather than replaced. After `captcha`, detail `password_form` (v1.4, EF7), the
    tab goes to the agent before any session exists, while the page's scripts may still hold the values for the post
    they make once the challenge is solved (SR-D I2): the same residual, without the session that made it moot.
  - **History.** After a classic form login, going back would bring the login document back from the browser's
    back-forward cache with the values in its inputs. `vaultd`'s page function empties the fields it filled on
    `pagehide`, so a cached login page holds no value (VAULTD.md; covered by `pagetest`). The browser's form-state
    restoration may still bring back the login name, never the password.

  When the clearing itself fails (twice), the tab is closed whatever the outcome and not handed over (SR3 L2).
  Closing the agent's login tab is best effort: if Paseo
  refuses, the agent keeps both tabs and `vaultd` logs `agent_tab_open`.
- **Timing.** `vault_wait` shows `waiting` until the receiver reports, but that does not hide the fill: `vaultd`'s tab
  appears in `browser_list_tabs` the moment the approval comes (`browser_new_tab` as the agent), so an agent that
  polls its tabs sees the start. The windows it then has in that tab: the page load and the readiness wait before
  round 1 (at least 0.5 s, up to about 10.5 s on a page that never finishes loading), the round's setup before the
  upload, the fill-to-click wait with the values in the fields (a random ~0.6–0.9 s, plus up to 2 s for a disabled submit control),
  and each watch after a round (1 s plus up to 15 s) while a filled form stays in the page (an SPA in flight, a wrong
  password that leaves the values). A misled agent can evaluate in that tab during any of them: hooks it sets after
  the arm are never called (above), but it can read the filled fields directly between the fill and the moment
  they are emptied, and a hook set before the arm meets only the builtins check (a speed bump).
- **The drop file**: it lives in the agent's workspace (Paseo's rule for uploads), `0600`, under a `.gitignore` of `*`,
  and holds AES-GCM ciphertext; its key is only in the fill script sent to Paseo. It is deleted as soon as the page
  reports that it has read it (at most 3 s, and in a `finally` either way). A concurrent `git add -A` or backup would
  capture ciphertext only; a crash that leaves the file leaves ciphertext only. The input it is uploaded into has a
  random label per round, so a page cannot plant a decoy input with the expected name. The round type is decided when
  the page function is armed (a fillable password field visible or not): a login-only round's file carries the login
  only, so a login step, its third-party scripts and any hook in it never receive the decrypted password, and a
  password field that appears during a login-only round is left empty.
- **Snapshots of a filled field.** Paseo's accessibility snapshot **can** show an input's value: for an input that has
  no label, no `aria-label`, `aria-labelledby`, `title` or placeholder, the snapshot script uses the element's value as
  its accessible name, password inputs included (`nameFor()` in Paseo's browser-automation snapshot script). A filled,
  unlabelled password field would then appear as `textbox "<password>"` in any agent's snapshot. What `vaultd` does:
  its page function gives **every field it fills** an `aria-label` (`Login`, `Password`) before it sets the value, so
  those fields show a label and not their value, and every filled field is emptied after the fill. **Residual risk:**
  fields that the site itself owns or fills (a copy of the password the page script writes into another field) are
  emptied only when `vaultd` can tell them (a mark, a password type, a password-like name); one without a label,
  placeholder or title could show in a snapshot of `vaultd`'s tab taken before the clear. Proposed upstream fix: Paseo
  should never use a password input's value as its name. The live leak check (PROTOCOL §13) looks at a snapshot taken
  right after a fill.

Residuals: `vaultd`'s tab is in the agent's workspace, so an agent that lists its tabs and evaluates in that one
**while** the fill runs reaches the filled fields during the windows above; a misled model can time that (the tab
appears at the approval), and a program in a loop can do it faster (4.19). A redirect to another origin between the
fill and the click (a site that sends the browser to its identity provider when the login field is left) loses the
result slot with the page: nothing was sent, but `vaultd` can read it as `done` with the detail `left_origin` (SR4
L1a). Site-level
persistence an agent could plant in the origin (a service worker of the site serving a cached page, storage values the
site renders as markup, a reflected XSS in a URL) runs in `vaultd`'s tab too; the record's own login page, used when the
record names one, keeps the agent's URL out of it. The login name may appear on the logged-in page, and the model then
sees it.

### 4.3 Approval fatigue

Every use asks the phone (R4), so people learn to tap "Approve".

- The phone shows the request's code; the chat shows the same code. A request the person did not start has a code they
  never saw.
- The phone shows the site from the record itself (`expect`, H4) and the receiver's pinned name, not text the
  assistant chose.
- A login the assistant asks for by an alias or a site that matches exactly one record goes straight to the approval,
  also the first time with a receiver (D8); the confirmation shows the site and alias from the record and the
  receiver's name, and needs Face ID. The person picks only when nothing or several records match (§7.3). Until
  v1.1 the first use of a login with a receiver needed an explicit pick first; that second look at "which login, on
  which receiver" is gone, and the approval sheet is the only check. What it costs: an injected or hostile agent
  can now put a prompt for any one login of the person on the phone from a receiver that never used it. It cannot get
  more than before (the same approval, the same site, the person's own tab, 4.1), and the limits of this section
  still bound how many prompts it can raise.
- Limits: 3 open requests and 20 requests in 10 minutes per person; one per tab; at most 6 confirmations (logins,
  reveals and re-pairs) per person in 10 minutes, the hub's own limit (FX-H), which vault keeps under itself
  (PROTOCOL §6.4). Only the first 3 of an hour break through Focus, and the person can mute vault's confirmations in
  the app (they still wait in its list). Only one pick alert at a time pushes
  urgently; while it waits, further picks arrive quietly and on the screen (L5). The alerts quote what the assistant
  asked for (an alias or a site, at most 64 characters): text an assistant chose, shown as a quotation.
- The confirmation names the agent the tab belongs to ("Agent: <title>", from the Paseo plugin's `vault_target`),
  so a login aimed at another agent's tab shows (L6).
- A denial makes the agent's answer say "Do not ask again unless the owner tells you to."

Residual: a person who approves without reading can approve a login an injected agent asked for. The harm stays
bounded by 4.1: the right site, that person's own tab.

### 4.4 A lying vault (a compromised or malicious module)

vault holds metadata and ciphertext. It can:

- **learn** which sites the person uses and when (metadata; accepted);
- **refuse service** or lie to assistants about statuses (availability; accepted);
- **spam** the phone with confirmations (the hub's confirm limits cap it; the person can switch the module off);
- **swap records**: ask the phone to re-seal record B while the assistant asked for A. The envelope then holds B's site,
  and `vaultd` fills it only on B's origins. A lying vault writes the `expect` too, so the phone cannot refuse this,
  but the sheet shows B's site **and alias** under "Checked", read from B's bundle itself (the phone fails `mismatch`
  on any other expected text): the person sees which login is asked for, whatever the title says. No value leaves
  its site.
- **pair a receiver of its own** and ask the phone to re-seal to it. A receiver is trusted only by a trust
  confirmation (PROTOCOL §8.3), and the phone approves one only on a **machine match** (G-PIN, SR3 H1): the key's
  fingerprint must equal the code the person scanned or typed on that phone, in the form `pair` a moment before or, when
  nothing is kept (the form was sent from the web or another phone), on the confirmation sheet itself. There is no
  comparison by eye any more. A key of vault's own shows "This is not the code you entered" with Approve disabled. The
  app ignores a prefilled value in a `pins` field (a lying vault cannot plant its own code there) and refuses the form
  `pair` if it loses `pins`. A receiver that was never trusted that way still meets the trust step at its first login
  (H6). This is the one decision that protects every later login: **approve a pairing only right after pressing
  Connect on your own Mac, with that Mac's code** (a stranger's QR that you scan yourself matches too, 4.13).
- **name the wrong hub** in the `pair_start` or `pair_wait` answer: `vaultd` binds statements and envelopes to what the answer says (and
  refuses an answer whose `hub` is not a plain https URL); a wrong string makes the phone refuse the statement
  (`receiver_key`), so logins fail closed. It cannot make a value reach anyone else.
- **replay** a receiver's old key statement: statements carry `not_after` and the request id (H5); an expired one is
  refused by the phone; a live one belongs to the real `vaultd`, which opens an envelope only for the request it made
  that key for, and destroys the key after one use.
- **seal an envelope of its own** to a receiver's short-lived public key (it is public) with values it chose, to log the
  agent into an account it controls on the site the agent visits. `vaultd` refuses an envelope not signed by the one
  device key it pinned at pairing (H11, D7, PROTOCOL §9.5): the signing key of the phone that approved the pairing,
  which vault hands over in `pair_wait`'s `device` after `confirm.VerifyAnswer` checked that phone's signed approval.
  There is no pinning on first use and no unconfirmed device any more. A vault that lies **after** the pairing cannot
  change the pin. A vault (or a hub, 4.5) that lies **during** the pairing can hand `vaultd` a key of its own as
  `device`: it can then seal envelopes `vaultd` accepts, with values it chose (accounts it controls), but never a value
  of the person's, which stay sealed to the phone; and the real phone's envelopes are then refused (`envelope_invalid`,
  detail `device_changed`), so the person's first real login fails with "pair again", visibly. Until then it can log
  the agents on that Mac into accounts it controls at every `vault_login`, with no prompt on the phone: it answers its
  own login confirmations with an envelope of its own (SR3 I1). Accepted (D7). The Paseo plugin's Details show the
  pinned phone's fingerprint, which the person can compare once with the phone in the app's device list.
- **seal a bundle of its own** from the phone's public agree key (SR2 M1): the phone opens it and re-seals values the
  module chose, behind a normal-looking approval, and the device pin does not help (the real phone signs). Fixed by
  the hub's authenticated bundles (`dsealed.v2`, family-hub FX-M1, vendored since VV1): the phone signs every bundle
  with a bundle key that never leaves it and refuses, before Face ID, any bundle it did not sign; vault stores and
  forwards bundles byte for byte, so the signature reaches the phone unchanged.
- **change the target** in the context to another tab of the same Paseo: `vaultd` fills a Paseo target only when that
  agent made it with `vault_target` in the last 30 minutes, checks that the tab is the agent's (in the workspace Paseo
  reports for it) and on the record's origin, and the confirmation names the agent; the harm is a login in another tab
  of the same person.
- **offer a bundle to the edit form** (the sealed prefill, PROTOCOL §4.2): any authentic bundle of the person, for any
  record, with any texts. The phone opens one only after its own signature check and one Face ID, and fills the login
  and the password only when **every** text field of the form equals, byte for byte, the text bound in that bundle;
  otherwise it shows them empty with a reason. So a stored secret is only ever shown, and re-sealed, beside the exact
  site, alias and hint it was sealed with: vault cannot get it re-sealed for another site without the person typing
  that site (and the app then says under the site that the login and password will be entered there). What it can
  still do: offer an older bundle of the same texts (the record's previous password: shown, and re-sealed if the
  person saves; nothing leaves the phone), or, ignoring its own rule, the bundle of another login of the same site
  that carries no alias (the one swap the text check cannot see; an honest vault never offers a bundle for a login
  that needs a name). The harm stays among the person's own logins of that site. Whether a value is drawn in clear
  is the phone's decision, not the form's: a key the phone ever drew masked stays masked, and with no record it is
  masked. The prefill writes nothing and sends nothing; it is a read of what every confirmation of the record already
  names.
- **ask for a stored login in sign-up mode** (SR-A M1): tell the agent to open a site's sign-up page and bind it,
  send `key_needed` for a sign-up of its own making, then write an ordinary login confirmation for the stored record
  of that site whose context says `"mode":"signup"`. The phone shows a normal login sheet and signs the context
  without reading it (it is module text); `vaultd` would then fill the stored login and password into the sign-up
  form of **the agent's own tab**, where a listener the agent planted reads them (4.20). Closed in v1.4 before
  release: the phone marks the envelope of a mint itself, under its device signature (`confirm.Envelope.Mint`), and
  `vaultd` refuses a sign-up's context without the mark and a marked envelope with a login's context
  (`envelope_invalid`/`mode`); a short-lived key also fills only the mode and the target it was made for, so a
  login's key never opens a sign-up's envelope and a sign-up's key exists only after `vaultd`'s own pre-check of that
  tab (PROTOCOL §9.5). A stored login therefore fills only in `vaultd`'s own tab (4.2). Every receiver that fills
  sign-ups MUST make both checks.
- **mint a login under a stored record's site and alias** (SR-A L4): a mint whose bound site and alias equal those
  of a stored record, with a login of its choosing (a look-alike e-mail it controls). One approved sign-up sheet,
  which shows that login, gives it an authentic bundle that passes every later `expect` of the record; a later
  `vault_login` of it (a login sheet shows no username) logs the agent into the attacker's account on that site, where
  the agent may order, upload or pay. An honest vault never binds a taken alias (PROTOCOL §4.3); before mints this
  harm needed a compromise during a pairing (D7). It needs a lying vault and the person's approval of a sign-up sheet
  that shows the foreign login. Residual; the app may warn on a mint that repeats the site and alias of a bundle it
  sealed before.

It cannot open a bundle or an envelope, so it cannot get a password, nor have a stored one filled where an agent's
script can read it.

### 4.5 A lying hub

Everything of 4.4, plus:

- **The sign-up mode** (SR-A M1): vault's answers to `vaultd` are not signed (PROTOCOL §8.1), so a hub can inject a
  sign-up's `key_needed`, and later the envelope itself, built from bundles and key statements it relayed, to have a
  stored login filled in the agent's own tab. The phone's mint mark and the key's mode stop it as in 4.4. Injected
  sign-up events start at most two pre-checks at once in the agent's tab (availability only). It can also mint under a
  stored record's site and alias (4.4, L4).
- It could forge a phone's decision: it gets no envelope that opens (envelopes are made on the phone), and forged
  envelopes fail the device signature (H11).
- It serves the web app's code, which could read a value typed into a web form. R5: logins are added from the iPhone
  app only (H2), which is not served by the hub.
- It could register a fake device key for the person: the app seals bundles to its own Secure Enclave key, never to a
  key the hub names, so new records are not redirected. A confirm routed to the fake device gets no envelope that the
  receiver accepts (H11, pinned device keys).
- It could seal a bundle of its own to the phone's public agree key: the phone refuses a bundle its own bundle key did
  not sign (FX-M1, see 4.4).
- **During a pairing** (D5, D7) it serves the form `pair`, forwards `pair_start`, the form's answer, the trust
  confirmation and the result. Until SR3 H1 it decided whether the phone's code check ran at all: a form served
  without `pins`, a failed form POST, a prefilled code field, or a trust confirmation sent at any other moment left the
  phone with nothing kept, and the sheet fell back to a fingerprint to compare by eye with a filled Approve; with D7 a
  hub that did that could relay every later login through the Mac. **What it can no longer do** (the app of the
  release that fixed SR3 H1): make the phone trust a key the person did not scan or type on that phone. The phone
  approves a trust confirmation only on a machine match, scanning or typing on the sheet itself when nothing is kept;
  a `pins` field starts empty whatever the form says, and the hub drops a module's prefill; a form `pair` that lost
  `pins` is refused; a code of the hub's own in the person's form shows "This is not the code you entered" with only
  Deny. **What it can still do:**
  - forge the phone's approval with a device key it registered for the person (vault's `confirm.VerifyAnswer` checks
    the signature against the key the answer names, and the hub is who vouches for device keys), so that the receiver
    is paired without the phone and `vaultd` pins the hub's key (D7). Then it can log that Mac's agents into accounts
    it controls at every `vault_login`, with no prompt on the phone (it withholds vault's confirmation and answers it
    with a forged approval and an envelope of its own, SR3 I1). No value of the person's: the real phone never
    pinned that receiver, so a real login to it shows the trust step first, and its envelopes are refused by `vaultd`
    (`device_changed`, "pair again"), visibly. The plugin's Details show the pinned phone's fingerprint to compare
    with the app's device list;
  - drop or stall the pairing (availability).

  It cannot read a value, or reach a receiver paired before or after the compromise. The one exception is the
  browser module's sealed receiver: the hub's deployer holds that module's KEK and volume, so a hostile hub can copy
  the receiver and receive the logins the person approves to it (4.17).
- **The sealed prefill** (PROTOCOL §4.2). It forwards the edit form's bundle to the app's session only (never to a
  browser) and checks only its shape. It can do what 4.4 says of vault (offer any authentic bundle of the person with
  any texts: the phone's text check keeps every secret beside the text it was sealed with), drop the bundle
  (the app then shows today's form), or serve a form schema that would draw the password in clear: the phone decides
  masking itself (a field key it ever drew masked stays masked; with no record, masked), so a lying hub cannot expose
  a password that way. Residual: a field the phone draws in clear (the username), once the person taps it, reaches the
  keyboard, a third-party one included; the app blocks no keyboard. The opened values live in the sheet only, as best
  effort, and the lifetime rules are as built, not absolute:
  - the sealed card is covered at once when the app goes inactive or to the background, and while the screen is
    captured (the capture state is read when the sheet appears, not only on a change);
  - the cover comes off only after a biometrics-only check passes (no passcode), and a fill that lands while the app is
    not in front waits for that check too;
  - a return after 60 s or more in the background wipes the values instead of asking again; a shorter one asks Face ID;
  - they are wiped on a cancel, when the sheet closes (the wipe covers the form's initial values as well, and a fill
    that arrives after the close is ignored), and when protected data becomes unavailable (the phone locks).
    iOS suspends the app a few seconds after it leaves the front, so a timer or the lock notice may never run while it
    is suspended: the time check on return is what bounds the lifetime, not a timer;
  - **Residual, the eye.** Once the person taps the eye on an opened password, that field is an ordinary text input:
    a third-party keyboard with Full Access, VoiceOver, copy and Universal Clipboard can reach it, like the username.
    The app blocks no keyboard.
  - **Residual, masking.** A password field is drawn masked by what the phone saw on its first honest read of the
    record (trust on first use): a hub that lies from the very first read on this phone can make it draw in clear.
  - **A form with a repeated or malformed field key** is never filled: the phone refuses it, so an opened password can
    not be copied into a text field and sent in `values`.
- **Residual, a partial edit.** A save replaces the stored login whole (PROTOCOL §4.2), and the module cannot open a
  bundle to see that the username is missing. The edit form's help line and the app's all-or-none rule guard against a
  password-only save; App Store 1.0.0 has neither, so there it still replaces the login whole. That loses the stored
  username (integrity of the person's own data); no secret leaves the phone.
- It could **swap authentic bundles**: when the person saves login A, hand vault another bundle the phone really made
  for the same person and form (login B of the same site, saved earlier), so that a later approval of "A" logs the
  agent in as B. The signature cannot tell (it binds the person and the form, not the record), and the hub cannot
  change a confirmation's `expect` without the module's `confirm.VerifyAnswer` refusing the answer. So every
  confirmation expects the record's `site` and `alias` as the form sent them, and the phone fails `mismatch` on a
  bundle that does not carry both (PROTOCOL §4.2, §7.2). The alias is optional (the owner's rule: the site's domain is
  the alias by default), and a bundle saved without one carries none, so its record expects the site only, and another
  login's bundle for the same site would pass that check. That gap is closed in vault: while another login exists for
  a site, a login without an alias of its own is **not used** (login, reveal, pick, show) until it is saved again
  with one, and a second login for a site is added only with an explicit alias (PROTOCOL §4.3). Every bundle that
  can be used therefore carries an alias that no other bundle of the person carries (an alias a bundle carries stays
  taken after a rename), or is the person's only login for its site.
  Residual: a bundle of the **same** alias, site and form saved earlier can still be handed over, e.g. the old
  password of a login saved again, or a deleted login re-added under the same name for another account of the same
  site. The harm is a login to the person's own older or other account on that site; nothing leaves the site. A
  record saved before aliases were bound, or saved with an empty alias, expects its site only; while it is the
  person's only login for its site that leaves nothing to swap with except such older bundles, the same residual.

### 4.6 Stolen capability, identity key or ticket

| Stolen | Gives |
|---|---|
| capability alone (every hop sees it: the hub and Cloudflare forward bodies that carry it in clear, L2, and the `pair_wait` answer that hands it over) | nothing: every call also needs the identity key's signature. A correct capability with a wrong signature is denied and alerts the person once an hour ("a forged call"); it no longer revokes the receiver, since anyone on the path could otherwise revoke it at will |
| identity key alone | nothing: every call also needs the capability |
| both (the Keychain item read on a compromised Mac session, or a backup of it) | the attacker can poll and publish keys, and receives envelopes **only for logins the person approves to that receiver**. Its calls spend its own limits, never the real `vaultd`'s (they are kept per `vaultd` process), and as soon as the real `vaultd` calls again after it, the two instances calling in turns trip the wire (§8.9 rule 5) and revoke the receiver; a second key for one request trips it too. The person revokes the receiver on the vault screen. |
| a sealed receiver's state with the key that seals it (the browser module's volume and its KEK, which the hub's deployer holds and a server backup may hold too, 4.17) | what "both" gives, and more quietly: the envelopes, so the logins and passwords, of the logins the person approves to that receiver; the copy carries the receiver's one instance id, so rule 5 never trips on it, and only a second key for one request does (4.17) |
| the re-pair ticket (memory mode) | only a request to the person's phone to re-pair, at a moment they did not expect; if the real receiver calls vault while that re-pair is pending it trips the wire; a denied or expired re-pair revokes the receiver (§8.7). Two holders asking at once cause at most 3 re-pair confirmations in 10 minutes; the newest names the key it replaced and an urgent alert says two copies asked (M4) |
| the hash of a revoked receiver's capability (kept 30 days, §8.8) | nothing: it is SHA-256 of 256 random bits, and it only lets vault answer `revoked` to a fresh call that has the capability and the signature; an old body replayed is only denied (L1) |

A capability in a logged request body is a logging failure; none of the code logs one (4.16). Sending
`HMAC(capability, op‖payload)` instead of the capability (L2) is a later protocol change; the alert-only rule above
takes away what an observer could do with it.

The identity key and the capability are in a Keychain item that only `vaultd` may read without the system's prompt
(§9.1). `vaultd` never adopts an item it did not make (SR2 M3): a new pairing deletes whatever sits under its account
(`<hub host>/<name>/<receiver id>`, unknown before vault's answer) and adds its own item, then checks its access list;
it refuses to load or update an item whose access list lets any program decrypt without a prompt. The access list is
only as strong as the binary it names: a Developer ID signature with the hardened runtime (4.19). A process of the
same user that can make the user approve that prompt, or that injects code into `vaultd`, is a compromised Mac session.

### 4.7 Cloned receivers

The tripwire (§8.9) revokes a receiver and alerts the person when two copies show: two different short-lived keys for
one request, a fresh call from a superseded generation, a call of the old generation while its re-pair is pending, or
two `vaultd` processes calling in turns (each sends a random instance id, new at every start; an id that calls again
after another id called is a second copy). A restart of the one real receiver never trips it (the old process is gone
and its id never comes back); a clone that polls while the original runs does, at the original's next call. A copy
cannot starve the original either: limits are per instance, and at most 6 instances of one receiver are served within
10 minutes. A copy that stays silent until the real one stops is not caught until the real one returns; it still gets
only logins the person approves to that receiver. A sealed receiver (the browser module, 4.17) sends one instance id
for good: its restarts and swaps never trip rule 5 and another id calling in turns with it still does, but a copy of
its sealed state carries that id and is caught only by two keys for one request.

### 4.8 Lost or stolen phone

- The records are sealed to that phone's Secure Enclave key, which needs Face ID with the current biometry set: a thief
  cannot approve or open anything.
- The sealed prefill of the edit form (PROTOCOL §4.2) opens a bundle on that phone too, after the same Face ID, so a
  thief gains nothing there either. A phone left unlocked with the edit sheet open shows the opened values only while
  the app stays in front: the sealed card is covered when the app goes inactive or to the background and while the
  screen is captured, it is uncovered only by a biometrics-only check (no passcode), and a return after 60 s or more in
  the background wipes the values (a timer cannot be relied on, as iOS suspends the app; the time is checked on
  return). They are also wiped on a cancel, when the sheet closes, and when the phone locks (best effort).
- The person removes the device in the hub; vault's confirms then report "no device can confirm" (H10).
- The logins are not recoverable without the phone. That is intended: the person adds them again from a password
  manager (AutoFill), on the new phone.

### 4.9 Lost or stolen Mac

- The Keychain item is in the login keychain, protected by the user's password and FileVault.
- The person revokes the Mac's receiver on the vault screen; it then gets nothing.
- No password is stored on the Mac.

### 4.10 A compromised Mac session at fill time

A program running as the owner can drive any Paseo tab (the agent endpoint, below), read the DOM of `vaultd`'s tab
while it fills, or, against an unsigned or ad-hoc `vaultd`, read its memory or load code into it. It gets the login
being filled and the session. Accepted residual risk; the defences are not having one, a signed `vaultd` with the
hardened runtime, and logging out after use (a Paseo daemon password does not help: any program of the owner can use
Paseo's owner socket, 4.19). Agents with a shell make this case reachable from a web page: 4.19.

### 4.11 A compromised or hostile login page

The page receives the values by design. Third-party scripts on the login page can read the password field, as they can
for a person typing it. Out of scope.

### 4.12 Replays

- Receiver calls: timestamp ±120 s and a nonce remembered 5 minutes per receiver (§8.1); `poll` is limited to 30 a minute,
`key` and `report` to 10 per `vaultd` instance, so a replay or a flood is cut off (§8.8); a call of a revoked
generation that is not fresh is only denied (L1).
- Envelopes: each opens only with a one-request key that is destroyed after the first open.
- Key statements: bound to the request id and `not_after` (H5).
- Pairing: a pending pairing binds once, to the first person who enters its code; `pair_start` and `pair_wait` carry
  `ts` and `n` and are signed by the pending key, so nobody but its holder can fetch the pairing. Tickets: single use; a
  used ticket is replaced at every re-pair.
- Confirms and results: the hub's ids and signed decisions (C2); vault ignores a result for a closed request.

### 4.13 Pairing code theft and guessing

The code (v1.1) is the fingerprint of a key that only the receiver holds (80 bits), so it is not a secret: seeing it
gives nothing to sign `pair_wait` with, and the pairing it fetches goes only to that key. What it allows is entering it
first. Someone who sees the code on the Mac's screen and enters it, as a person of the same hub, before the owner
binds the owner's Mac to themselves: it is then their receiver, filled with their own logins, and no assistant of
theirs can aim it at the owner's tabs (a Paseo target must be made by a Paseo agent on that Mac, PROTOCOL §10). The
owner's form answers "No Mac is waiting with this code". **The Mac itself cannot tell whose phone paired it** (SR3
L4): it shows "Paired", the hub and its name exactly as for the owner. The signs are the owner's form refusing the
code and, in the plugin's Details, a pinned phone's fingerprint that is not the owner's phone's (the app's device list
shows it). The owner unpairs and pairs again. Do not show the code to anyone (a screen share, a photo, a screenshot).

**QR-jacking**, the other way round: anyone on the internet can start a pending pairing on the person's hub and show
its QR on a page or in a message ("scan to re-pair your vault"). If the person scans it in Vault → New connection,
the phone says "Matches the code you entered" (it does), and one Face ID trusts that stranger's receiver in the
person's vault with their phone pinned. An injected assistant can then aim logins at it; since D8 a login that names
one record goes straight to the confirmation, which shows the receiver's name. **Only scan the code your own Mac
shows, right after you pressed Connect on it.**

With the polished app the confirmation opens in the pairing sheet itself (PROTOCOL §8.3, step 4), and when the code
came from that sheet's camera a few seconds before and matches, Face ID **starts by itself**: for a first pairing there
is **no tap left after the scan**, and the Face ID prompt is the last pause. Before it starts, the sheet shows the
hub's name for the module, "Connect “<name>”?" with the name that will be pinned, and that this computer will receive
the logins the person approves; it lists the receivers the person already has and warns on one with the same name,
which keeps the Approve button instead. A typed or pasted code, VoiceOver, a cancel or leaving the app keeps the
button too.

Guessing needs a code of a pending pairing (500 at most at a time, each 10 minutes) out of 2^80, with at most 10 codes
an hour per person that match nothing; a pending pairing is refused to everybody once bound. Codes are never logged.

### 4.14 Wrong-target fills

The target string comes from the assistant. For Paseo, `vaultd` fills only a target the named agent made itself with
the plugin's `vault_target` tool in the last 30 minutes (the tool tells `vaultd` over its control socket, with the
calling agent's own id, which no argument can change); any other assistant of the person (another Paseo agent, a chat
assistant) that names that agent's tab gets `target_gone` (detail `unbound`). The confirmation names the agent
("Agent: <title>", L6). `vaultd` also checks that the tab is the agent's and on the record's origins. Residual: the
agent's title is text the agent or the person set; it names the agent, it is not proof of anything. A program with
the owner's rights can bind any target (the control socket is the user's, 4.19).

### 4.15 Existence oracles

`vault_login` and `vault_reveal` answer the same, with the same timing, whether an alias or a site exists. An unknown
alias goes to the person's phone as a pick; nothing comes back to the assistant but `waiting`, then `denied` or
`expired` or the outcome of the login the person chose. **Accepted low leak (SR3 L1):** since D8 a login that names
one record (an alias that exists, or a site with exactly one login) goes straight to a confirmation, which expires
after about 2 minutes (3 at most); a pick expires after 5. An assistant that asks and lets the request go unanswered
can tell from the time to `expired` whether that alias or unique site exists: it learns that a name exists, never a
value. It is noisy (every probe puts a confirmation or a pick in front of the person, who can deny it at once), and
holding the direct path back to 5 minutes would cost every missed push 3 more minutes and block the agent's retry on
the same target, which the owner chose not to pay. Likewise, while the person has no phone that can confirm, a direct
login ends `no_device` at once and a pick only after the person picks. `vault_aliases` lists only logins already used with that
receiver. The one difference, `needs_name` for a login that cannot be used until it has a short name (PROTOCOL §4.3),
is now given for any alias, `recent` or site that goes straight to such a login, whether or not the receiver used it
before (D8; until v1.1 only for a login `vault_aliases` already listed, because `known` decided what went straight).
It tells an assistant that the person has a login without a short name of its own for that site: a site name the
assistant already chose, nothing about the login's contents, and only while the person has two logins for one site.
`vault_reveal` answers the same for it and tells the person on the phone. Nothing else differs: an alias that exists
and one that does not both answer `waiting` with the same text, and the pick or the confirmation reaches the
person's phone, not the assistant; the assistant sees only the outcome.

### 4.16 Leaks through logs, files and memory

- No value, capability, ticket, pairing code, private key, envelope, file content, page URL or origin in any log of
  vault, `vaultd` or the plugin (§9.8), and not the path of Paseo's owner socket either. Report details are fixed codes.
- `vaultd` writes no value to disk; the drop file holds ciphertext (4.2).
- Memory: values are kept as byte slices and overwritten after use. Go may still leave copies (decoder buffers, the
  garbage collector) until the memory is reused, and JavaScript strings in the page cannot be wiped. A memory dump of
  `vaultd` or the browser shortly after a fill can hold that login: covered by 4.10's assumption.
- The tests run whole logins with marker values (fake credentials) and look for them in every log line, every body sent
  to vault, every Paseo tool argument, the status and every file left behind (`TestNoLeak`, and the log checks of the
  module's core tests); the live leak check (PROTOCOL §13) repeats it on the real system.

### 4.17 The server receiver (the browser module)

On the server the receiver is the browser module's main process, one receiver per person who connects it, in mode
`sealed` (PROTOCOL §8.10); no `vaultd` runs there. Its identity key, its capability, the pinned phone's key and its
instance id are kept in the person's state on the module's volume (`/data`), sealed under a key derived from the
module's KEK and the person. A restart or an update of the module goes on with the same receiver: the person connects
it once and never approves a re-pair.

- **What the module sees** is what `vaultd` sees (§2): its identity key and capability, a short-lived key per login
  (in memory only), and the values of one login for the seconds of its fill, which the module overwrites after. The
  browser worker that fills holds no module key and no volume. Between logins nothing on the volume opens a login: no
  value, no envelope, no short-lived key, and the bundles stay sealed to the phone (§3).
- **Where it fills.** These checks are the browser module's own (vault cannot see them), at the level of `vaultd`'s:
  - **The session.** The fill goes only into the person's running session that the target names.
  - **The tab.** It goes into the tab `browser_login` bound, which is named by the tab's id, stable for the tab's
    life. The fill goes ahead only while that tab is the active one and its top-level page is on one of the login's
    origins. A target is bound for 30 minutes, and is dropped when the browser stops.
  - **The session is the fill's alone.** From that check to the end of the fill, no assistant tool and no input of
    the person reaches the page, and no fill runs while a hand-off is open. The worker's page events of the fill are
    not used, because a URL may hold a value until the values go to the worker's guards.
  - **The mode.** It comes only from the phone-signed context, and must agree with the phone's own mint mark
    (`confirm.Envelope.Mint`). The envelope must name the mode and the target of the key the receiver published for
    it. So a sign-up's key exists only after its pre-check of that tab passed, and a login's key never opens an
    envelope marked sign-up.
  - **The engine.** The fill itself is vault's engine (`fill`), as in `vaultd`. A login fills in a tab of the
    engine's own, next to the bound one, and that tab is handed over after a login that went on, or one a challenge
    stopped (`captcha`). The tab is left the active one, for the person to solve the challenge through
    `browser_handoff`. The module's report carries no tab: the tab stays in the person's own session.
  - **Checks in the page, at the moment of filling.** The document's origin and its top-level page's origin must be
    the login's. The form's `action` (or the submit button's `formaction`) must stay on that origin, and the form must
    send by POST. A login never fills a sign-up or password-change form; a sign-up fills only a sign-up form. A page
    that sends the password in a URL gets its tab closed.
  - **A navigation aborts the fill by construction.** The values exist only in the armed document, which decrypts
    them from the upload. A new document has neither the listener nor the key.
- What the checks leave:
  - A misled assistant can still choose which page of the right origin gets filled: the person approves the site on
    the phone, not the page.
  - For a sign-up, a listener the assistant planted in its own tab before the fill can catch the new password (4.20).
- **The page's main world.** As in Paseo (4.2), the engine's page functions run in the page's own world (Camoufox's
  `main_world_eval`). Before v1.3 the module filled from Camoufox's isolated world: the page's scripts could neither
  see nor hook the filler's code. The engine's own checks take that place:
  - the values cross only as AES-GCM ciphertext through a file input, with their one-time key only in the page
    function's text;
  - the builtins on the value path are judged against a pristine realm before use; a replaced one ends the fill
    `backend_unavailable`/`page_builtins`;
  - the form is sent at once, and every filled field and every password field is emptied after.

  The snapshot's ref table stays in the isolated world, out of the page's reach (in Paseo it is a property of the
  page's window). Residual: a page that hooks its own document's events sees a value as it is pasted (4.2's model; for
  sign-ups in the agent's own tab, 4.20). For a login, the engine's own tab has run no script of the assistant.
- **After the fill.** The worker masks the values in every answer and event it sends, for the rest of the browser's
  life (a sign-up's login, the assistant's own input, is not masked). It also keeps any field that holds the password
  a password field.
- **No submitted value is kept.** The browser saves no password (and offers none), keeps no form history of text
  fields, and has no address or card autofill and no form data in the session store. The profile the worker hands
  back holds only cookies, the sites' storage and permissions, never logins, form history, history or caches. A test
  fills and sends a login and finds neither value anywhere in the profile.
- **A small residual.** Once the worker masks a password (an earlier fill of it in the same browser), the tab list
  the engine reads masks it too. A later fill of the same password, on a page whose script sends it in a URL, is then
  not caught by the engine's URL check: the tab is handed over (`done`) instead of being closed with
  `no_login_form/form_method`. The URL stays masked in everything the module returns.
- **No re-pair door.** A sealed receiver gets no re-pair ticket and vault refuses its `repair` (PROTOCOL §8.7,
  §8.10): nobody can put a re-pair confirmation on the person's phone in its name, and no denial or expiry of one
  revokes it (what a memory-mode ticket allows, 4.6). A lost volume or KEK leaves the person unpaired: they connect it
  again, a new receiver.
- **"KEK compromise" is wider than the module.** The module's KEK is not the module's alone: the hub's deployer made
  it, keeps it with the hub's other secrets and runs the module's volume. Whoever holds the volume together with that
  KEK holds the receiver. That is the hub's deployer, the server's root, and anyone with a backup of the server that
  holds both the module's volume and the deployer's secrets, wherever that backup is kept.
- **A copy receives approved logins, not only the sealed data.** A copy of the sealed state has the receiver's
  identity key, capability and instance id, and polls and publishes keys like the receiver. When it answers a
  request's `key_needed` first (the first key is the round's: the real receiver's next poll no longer sees it), it
  receives that login's envelope once the person approves it on the phone, opens it, and has that site's login and
  password; the real receiver sees nothing wrong. Every login the person approves to the browser module while a copy
  runs can go to the copy. The tripwire hardly helps: rule 5 cannot tell the copy from a restart (the same instance
  id), rules 3 and 4 concern re-pairs, which a sealed receiver never makes, and only rule 1 trips, when both copies
  publish a key for one request and round; a copy that runs while the real one is stopped is not seen at all. Stored
  logins stay out of its reach: it gets only what the person approves, as a copied Keychain item (4.6).
- **Accepted.** Those holders already have every person's browser profile with its live site sessions and files, and
  all of them but a backup thief have the server, where every fill of this receiver runs anyway (§5). The person
  still sees every login on the phone, with its site and the receiver's name. Keep a backup that holds the module's
  volume and the deployer's secrets as safe as the server itself; if one leaks, disconnect the browser module in
  Vault (the copy's calls are then refused) and connect it again.
- **Swaps.** For a moment the old and the new main process of an update may both run. With the one instance id they
  are one instance to rule 5. Two processes that both answered one `key_needed` would publish two keys and rule 1
  would revoke the receiver, so the module polls from one process at a time (PROTOCOL §8.10).

### 4.18 Denial of service

Anyone who can reach the hub can spend the public sub-path's limits (per address, and per module); logins then fail
closed (`receiver_offline`). The module's 500 pending pairings can no longer be held (SR3 L3): at the cap a new one
makes the oldest unbound one expire, and a refresh does not make a pending pairing younger, so pairings nobody enters
never block new ones. A flood can still push out a person's pending pairing before they enter its code: it takes 500
new pending pairings in that time (some 17 addresses at the hub's 30 calls a minute for a code entered within a
minute); the Mac then shows the pairing expired and the person presses Connect again. A bound pairing is never pushed
out. Accepted: no value is exposed. Inside the module (L4): `vault_wait` and held polls sleep until the person's state
changes or a timeout is due, never reload it on a clock; at most 4 `vault_wait` calls of one person are held at once;
a call that has neither a known receiver's capability nor its signature is refused before any store read; `pair_wait`
looks its pairing up before it keeps anything in memory, and the limiter's keys and `pair_wait`'s last answers are
swept once a minute, so calls from keys nobody paired leave nothing behind. Anyone on the path (hub, Cloudflare) sees receiver ids
and capabilities and can make the person's phone show a "forged call" alert at most once an hour per receiver. A
`vaultd` that crash-loops through more than 6 starts within 10 minutes is refused (`rate_limited`) until its earlier
instances age out; it is not revoked. An assistant of the person (or one misled by a page) can spend the person's
confirmation budget (6 in 10 minutes, the hub's limit, PROTOCOL §6.4) with logins or reveals: further logins then end
`too_many_confirmations` and a re-pair of a restarted memory-mode `vaultd` waits, for at most 11 minutes. A re-pair
the hub refused `rate_limited` revokes nothing (nobody decided). Accepted: nothing is exposed, and the person sees
every one of those confirmations.

### 4.19 Agents with a shell (Paseo coding agents)

A Paseo coding agent runs commands as the owner. A page that injects it ("run this", "add this line") turns it into
4.10's compromised session, and what the person sees on the phone is the normal flow. Open boundaries, as of this
version:

- **Paseo's agent endpoint** (`/_internal/mcp/agents` since Paseo 0.22; `127.0.0.1:6767/mcp/agents` before). Up to
  Paseo 0.20.3 it was open to any local process when no daemon password was set. Paseo 0.21 made every call
  authenticate, with a `0600` local-credential file of the user as the owner's key; Paseo 0.22 takes the owner on its
  **owner socket** (`0600`, in a `0700` directory of the user, PROTOCOL §9.6) without any header, and an owner caller
  may act as any agent: any program of the user can still connect to it and drive any tab as any agent, including
  `vaultd`'s tab during a fill (it is in that agent's workspace). A daemon password does not close this (the owner
  socket needs none). Agents get a capability token of their own that only acts as themselves.
- **`vaultd` calls Paseo as the owner through the owner socket** (v1.2.1; v1.1.2 to v1.2.0 sent the local
  credential): owner-level access to Paseo for every call of the fill, so that it can still act as the agent the
  target names. This is the same trust as before, not more: `vaultd` runs as the user, who may use the socket anyway.
  It holds no credential now. Before each fill it checks the socket as Paseo makes it (a socket of the user with no
  group or other access, in a directory of the user with none either, neither of them a link), so the drop file and
  the page functions that hold its key never go to a socket another local account made, for example in a `/tmp`
  directory it created first: Paseo refuses to start there, and `vaultd` refuses to call it. It checks again before
  every connection it opens during the fill. Left: between a check and its connect another account could swap the
  socket's directory only when the directory above it is one that account may write without the sticky bit (a
  `TMPDIR` or `XDG_RUNTIME_DIR` set into a shared folder); macOS's per-user `TMPDIR`, the sticky `/tmp` and
  `/run/user/<uid>` leave no such gap. A program of the user itself can replace the socket at any time, even while
  Paseo runs: the same-user case above. After a refusal (`401`, `403`, `404`, `429`) the fill sends no more requests.
- **`vaultd`'s control socket** takes `pair`, `pair_cancel`, `unpair` and `target` from any process of the user:
  `unpair` then `pair` with another hub points `vaultd` at a hub the attacker runs. Its fills then
  carry values the attacker chose (the attacker's accounts), never the person's: the person's logins stay sealed to the
  phone and to the real hub's receiver.
- **`vaultd`'s binary, its build and its start**: the binary, the plugin's checkout, the Go it builds with and a
  LaunchAgent plist are all the user's. Both builds use the hardened runtime with no `get-task-allow` and no DYLD
  environment entitlement, so the dynamic loader ignores `DYLD_INSERT_LIBRARIES` and a debugger cannot attach: `make
  sign` with a Developer ID (the Keychain item's access list names that identity, stable across updates), and since
  v1.1 the Paseo plugin's own build on the Mac, signed ad hoc (D1; it runs `vaultd` as its child, no LaunchAgent).
  An ad hoc signature changes with every build, so the access list cannot tell a new release from a binary a program
  of the user swapped in or built from edited sources: macOS asks once for the Keychain item after every rebuild, and
  that prompt is the only signal. **Always Allow only right after updating the plugin yourself**; a prompt at any
  other time means something else rebuilt or replaced `vaultd`. Such a binary gets the identity key and the
  capability (a receiver of its own until it is revoked) and the logins the person approves to it, never a stored one.
- **The login itself**: such an agent can watch `vaultd`'s tab with a loop of `browser_evaluate` calls, or swap the
  page's builtins before the fill, and take the one login the person approves for it.

What vault still guarantees against it: no login is used without the person's approval on the phone, no stored login
can be opened without the phone, a login it gets is the one approved (the right site, the right receiver), and a copy
of the receiver it makes trips the wire (4.7). What it cannot: keep the approved login from a malicious program running
as the person. Decision for the owner (SR2 H2): limit logins to agents without code execution (the plugin would refuse
`vault_target` for agents with shell tools, and `vaultd` would keep an allow-list), or keep them for every agent with
this residual stated, as now.

### 4.20 Sign-ups (v1.4)

`vault_signup` (PROTOCOL §6.7, §7.4) has an assistant create the login of a new account: the phone makes the password
and the record after Face ID, and the receiver fills the sign-up form in the agent's own tab.

- **R5 holds in substance.** Every record is still made by the phone after Face ID: a sign-up's record is the bundle
  the phone sealed to itself while it approved the mint, exactly as a submission of the add form; vault and the hub
  only carry ciphertext and the login. The decision the phone signs (`fh-confirm-decision/v2`) covers that bundle, so
  a hub that swaps it breaks the signature vault checks; the phone binds hub, module, account, person and form into
  it and opens it later only when everything matches.
- **A lying vault (or hub) can mint a login for any site and login.** The person sees both on the sheet before Face
  ID, the password goes only to a receiver the phone pinned, and the harm is a record and an account the person did
  not want (clutter), or, with the site and alias of a stored record, a bundle that later logs the agent into an
  account the attacker controls (4.4, SR-A L4). It can shorten the password to the phone's floor
  (`max(8, min(12, max))`: 12 characters, or the site's cap when that is between 8 and 12), never choose it: the
  phone draws uniformly random candidates and the rules (length, pattern, runs) only reject, which loses at most
  about 10 bits of a candidate's entropy. vault never passes the page's `pattern` to the phone (the phone's regex
  engine runs it with no time limit, SR-A L3); a lying vault still can, and stall the approval with one that
  backtracks badly (availability). A password slipped in as a given value: the hub refuses a given value for a field
  the manifest marks as a password, a check that rests on the module's own manifest; whatever the item says, the phone
  shows every given value in clear, and that is the barrier.
- **The login passes the hub and its TLS front (Cloudflare) in clear** (the tool call, `key_needed` in the poll
  answers, the mint item): it is the assistant's own input, never a value of a record. The password never does.
- **A misled agent can register accounts in the person's name.** It could before, with a password of its own; now
  each sign-up needs the person's Face ID, shows the site and the login on the sheet, and stays in the Activity.
- **Old receivers never get a sign-up's envelope.** A receiver that publishes a sign-up's key without echoing its
  mode predates sign-ups and would fill the envelope as a login: vault ends the request `receiver_outdated` before the
  phone rings. A receiver takes the mode only from the phone-signed context, and only when the phone's mint mark and
  the key it made agree with it (4.4, SR-A M1): a stored login is never filled in sign-up mode.
- **An unconfirmed record may hold a password the site never took, and a site may hold the password of an
  unconfirmed record.** A new attempt for the same site and login replaces an unconfirmed one only when a login with
  the new password went through (its first `done`, SR-C L2: a `signed_up` reading did until then, and a site that took
  the earlier attempt may answer a later one with a page that reads `signed_up`); until then both are kept and marked
  "unconfirmed", so no password the site may hold is lost. That first `done` also deletes another attempt that read
  `signed_up` (SR-D L1: its password was never set, and it would stay a working-looking login). After the approval, every end that may have sent the form keeps the record (`unclear`); only ends that
  sent nothing delete it (a sign-up's `timeout` is one: a receiver reports it only before anything was filled, or
  when the page function said it stopped before sending, `page_late`, v1.4 EF4).
  An approval on another phone than the one the receiver pinned ends `device_changed` before anything is written or
  handed out. An unclear sign-up for an account the person already has (the commonest cause) leaves their stored
  login working unless its site text is the sign-up's origin exactly (PROTOCOL §4.3); `needs_code` after a login with
  an unconfirmed record keeps its mark (only `done` proves the password).
- **Existence oracles (4.15).** `vault_signup`'s answer and timing never depend on the records but for their count
  (`too_many_records`); the alias the login gets, and so whether the wanted one was taken, is told only after the
  person approved.
- **Sign-up keys** (`vault-signup/v1`, a hash of the origin and the login) are not secret, as an e-mail is guessable;
  they only spare vault keeping the login text after the request.
- `recent` never moves for a sign-up, so an assistant cannot make its new login the one `vault_login("recent")`
  uses.

**The fill in the agent's own tab.** A sign-up (`vault_signup`, envelope `mode` `signup`, PROTOCOL §9.6 "Sign-up mode") is filled in **the agent's own
tab**, not in a tab of `vaultd`'s: a sign-up is often several steps the agent has half filled (names, consents, an
e-mail step), and a fresh tab would lose them. That gives up the protections that came from `vaultd`'s own tab (4.2):
no window of the agent's pages holding a reference to the fill's tab, no script of the agent's having run in it, the
fill's tab never being the agent's. In the agent's tab the agent has run whatever it liked with `browser_evaluate`
before it called `vault_signup`.

**Residual: an agent that planted a listener in its own tab before the call can read the new password.** An `input`
or `paste` listener on the document, a wrapped value setter of a field, a `MutationObserver`, a popup or frame that
watches `window.opener`, a poll of the field's value: the page function fills the field through the native setter
and fires the paste and input events a real paste fires, and any of these sees the value (`pagetest`'s control test
"THREATS 4.20" shows the listener case). A page-injected agent (4.1) or a program of the user's driving that agent's
tab (4.19) can arrange it. What still holds:

- **The value-path builtins** (4.2 "Page builtins"): a hook on a builtin the key, the drop file or the value passes
  through (`crypto.subtle`, `JSON.parse`, `TextDecoder`, the value setter and getter, `dispatchEvent`…, and in sign-up
  mode `RegExp` and `RegExp.prototype.exec`, which the pattern check runs the value through), judged by a fresh
  `about:blank` realm's `toString`, is never called: since v1.4 (EF1) the pristine realm's builtin serves in its
  place; without a trusted pristine realm it is refused (`backend_unavailable`, `page_builtins`), and the awaits run
  on the page function's own realm's intrinsic promises, never on the page's `Promise` or its `then` (v1.4, EF1b: a
  zone.js page is filled; the intrinsic is checked at the arm and each awaited promise right before its `await`,
  4.2 "The awaits"). The pre-check runs
  the same check before the phone rings. As in 4.2 it is a speed bump against a page that knows this code, not a
  barrier; it says nothing about listeners, which are not builtins, and since v1.4 it no longer refuses a page that
  hooked a builtin and also listens (4.2: the hook is bypassed, the listener hears the paste as on any page).
- The login and the password never travel in a tool argument: the drop file and its key in the function text, as for
  logins; the pre-check carries a 32-bit hash of the login, not the login.
- **The form is sent at once**, in the same task as the fill (after the short pause of a person's paste), and every
  field the fill touched and every password field of the tab is emptied afterwards (`clear.js`); a classic POST
  empties the filled fields right after the click (without events, EF2) and again when the document is left
  (`pagehide`). The password is
  in the agent's page for about a second when the form goes away, and up to the end of the watch (at most 15 s) when
  the site keeps it on the page (an error, "e-mail taken"): an agent polling its tab during that window reads it
  directly, as in 4.2's timing note. **A late page function fills nothing** (v1.4, EF4): the round has a deadline
  the page function counts from its arm by `Date.now` (3 + 8 s for a sign-up), `vaultd` waits for its slot until that
  has passed, and its clear sets a cancel mark; before it decrypts, before each field and before it starts the send,
  the function checks both and, once either has passed, empties what it filled and stops: no value goes in and no
  send starts after a check said late, but page code the send itself runs (the page's listeners of the pointer events,
  a getter of the form's address) may delay it past `vaultd`'s wait (SR-C I2); its slot says `submitted` before that,
  so `vaultd` then keeps a sign-up's record (`signup_unclear`), never "nothing sent". Until EF4 a page whose own work
  (or another heavy tab of the site in the same process) held the function past `vaultd`'s wait had it fill and send
  after `vaultd` had reported and emptied the tab, leaving the password in the agent's page. Residuals: a field filled
  right before the deadline holds the value until the function's next check (one field's paste, a fraction of a
  second) or the clear; the deadline rests on the page's clock (the pristine realm's `Date.now` when the page replaced
  its own), so a system clock set back during a fill lengthens it, and the cancel mark then still stops the function
  once the clear has run. Without a pristine realm a replaced `Date.now` gives way to the page's `performance.now`
  (v1.4, EF5, R1's R-a: a consent manager that blocks the frame beside a timing library's `Date.now`, which v1.4.0
  filled), judged native by the page's `toString` exactly as `Date.now` was, and the one clock of the deadline and of
  every check of it (a monotonic one, which a clock set back does not lengthen). With neither native the fill is
  refused as before: the cancel mark alone cannot stand in, since a late function could send between `vaultd`'s last
  reading of its slot and its clear, and `vaultd`'s "nothing sent" (a sign-up's record deleted) would be wrong.
- The tab stays the agent's, emptied. When it could not be emptied, or its URL carries the password (a page script
  sent the form by GET), it is closed. **Page memory** (4.2) applies here, and more so: there is no hand-over
  boundary, the agent keeps the very tab, and after `signup_unclear` (the common case: an error, "e-mail taken") the
  form stays mounted with its state. A single-page app's form state, a request or mutation cache, or a kept request
  body can hold the new password well after the watch, readable with one `browser_evaluate`: longer than the second
  or the 15 s above.
- The sign-up mode fills only a sign-up form (the sign-up rule): never a form with a `current-password` field (by
  its autocomplete or its words; a field the page marks `new-password` only by the words a person reads, never its
  id or name: the bench's F5; one marked `current-password` whose id or name reads as a sign-up likewise, a forum's
  sign-up form: F12; a lone one marked `current-password` by its autocomplete only on a form that is plainly a
  sign-up, F23, EF5: its sending control reads as a sign-up and none of its controls as a log-in, the page's path or
  title reads as a sign-up and its title not only as a log-in, no log-in heading and no forgotten-password link on
  the page; residual: a login form with all of that, a sign-up control and title but a log-in purpose, would take a
  new password the site refuses, the record staying unconfirmed), three or more password fields, a password field
  already filled, a form posting to
  another origin, or one whose submit controls all read as a log-in; never the login field when it holds another
  login (`login_mismatch`). A sign-up control outside the form is clicked only for a field that says it is a new
  one, only when it is the one such control near the form and belongs to no other form, and never beside a log-in
  control tied to the form (F12); the form's action is still checked and its native submission still watched.

Accepted: the password is a fresh, random one of a **new** account, made by the phone for this sign-up only; it opens
nothing else, and the person approved the sign-up on the phone. If in doubt, change it through Vault (the phone makes
a new one). A login (mode absent) still fills only in `vaultd`'s own tab (4.2), and a stored login never reaches the
agent's tab (4.4, SR-A M1). A login refuses a form the sign-up rule takes on positive evidence (a sign-up button and no
log-in control, or, unless every submit control reads as a log-in, a sign-up heading or path, or, in a login's first
round, `new-password` with neither a heading that reads as a log-in nor a forgotten-password link or control in the
form: some login forms set `new-password` to keep the browser's autofill away, FX-V's risk, EF1) and a `new-password`
field beside a name or another password field; a sign-up never fills a login form. In round 2 (a password step after a
login step the site took) `new-password` alone is no evidence (v1.4, EF5, R1's R-c: a bank's password step that sets
it beside a "Next" button, which v1.4.0 filled and EF4 refused); a sign-up heading, control or path still is.
Residual (SR-A L6): a registration form with none of that
evidence (no `new-password`, a neutral heading, button and path), or whose only evidence is `new-password` beside a
log-in heading or a forgotten-password link, or, in round 2, `new-password` alone (the shape an unknown login's
first step can bring up), looks like a login form and is filled as one when a login lands on it;
it is on the record's own origin, so nothing leaves the site. The reverse stays refused: a login form whose only
mark is `new-password`, with a neutral heading and button and no forgotten-password link, has the shape of a
one-field registration form and is refused (`no_login_form`, `signup`), nothing filled.

Smaller residuals: the outcome is judged from outside (password fields gone: `signed_up`; the sign-up's fields
still there, the site's login page, a further sign-up step, or a challenge on the page: `signup_unclear`). A site that
shows its login page right after the sign-up cannot be told from outside whether it made the account ("confirm your
e-mail, then log in") or refused it ("that e-mail is registered, log in"), so it reads `signup_unclear`, detail
`login_page` (v1.4, EF2), never `signed_up`: `signed_up` replaced the unconfirmed records of the same site and login
until SR-C L2 and could drop the one password an earlier attempt got the site to take (now only a login's first `done`
replaces them, PROTOCOL §7.4). Both records stay marked until a login with one of them reads `done`; the cost is a record that stays unconfirmed after a sign-up that worked. A
step after the password step is told by its words (a sign-up heading or control beside a username or a select), or
(v1.4, EF4, the bench's F21) by an empty field beside submit controls the page keeps disabled until it is filled: a
welcome page that reads as a sign-up and asks for a name reads `signup_unclear` (`next_step`, the record kept), and
so does a page after a sign-up that worked that shows an empty text field beside a disabled submit control (a voucher
box: the record stays unconfirmed until a login proves it); a further step that reads as nothing and lets the person
go on stays `signed_up`. The new account's page (v1.4, EF3: a password change form
beside a log-out control) reads `signed_up`, detail `account`: it is told by the page, not by the session behind it,
so a site that answers a sign-up it refused with the account page of a session that was already logged in on that
browser (another account) would read `signed_up` (the unconfirmed records of the same site and login stay until a
login's first `done`, SR-C L2); an
agent's tab on a sign-up page rarely holds such a session (a site shows its sign-up form to a person who is logged
out), and the probe wants both the change form and the log-out control. A challenge whose response field holds a
token counts as solved (EF3; the probe reads whether the field is empty, never its value): a provider that fills the
field before the person passed would leave a sign-up that waits for it reading as `signed_up`, as for a challenge the
probe does not know (a site's own picture puzzle, a provider's frame on an address it does not list). And once the
values reached the page a sign-up never ends with a "nothing sent"
outcome unless the page function or `vaultd` said so before sending, so a Paseo failure after the upload keeps the
record (`signup_unclear`) rather than lose a password the site may hold. That holds after the click too (SR-D L3):
the page's own handlers run before the page function can stop a GET or off-site submission or see that the click
changed the password field's type, and they may have sent the form already (a handler that posts with `fetch`, a
wizard that reuses the field), so those end `signup_unclear` with their detail; until then they read "nothing sent"
and deleted the one password the site may have taken.

**Readings that claim no more than the watch saw (v1.4, EF6).** A send that nothing answered (no navigation, no
request of the page completed since the send, every filled field as the fill left it, no error, challenge or invalid
mark: the bench's F27, where the fill pressed a control that sent nothing) is `signup_unclear`, detail `no_effect`,
for a sign-up and `not_accepted`, detail `no_effect`, for a login, never `form_stays`, `rejected` or
`login_rejected`. The requests are counted by a `PerformanceObserver` the page function sets on the form window and
the top window at the send, which sees resource entries only: a request over an open WebSocket, one a Worker makes,
and one still pending when the watch ends (15 s) are not counted, so a sign-up keeps its record there (a site that
took the form that way and showed nothing for 15 s reads `no_effect` and stays unconfirmed, never deleted); a login's
`not_accepted` would then wrongly say the login was not sent, which changes no record. Any resource entry counts,
an analytics beacon after the click too, so the rule errs towards "the site may have answered". What the page function
stores for it on the top window (how many fields it filled, the filled login field's `id`, `name`, `type` and
`autocomplete`, whether a request completed) is page structure, never a value; the page can rewrite it, as it can
draw any page it likes, so it decides only which unclear reading the watch gives. Before the send the page function
reads each filled field back by emptiness and, for a password field, by length (a script that cut or changed it would
have the site keep another password than the record), and gives a field that lost its value one refill, the same
paste imitation: the page hears the value once more in the same events, no new exposure. What it was filled with is
kept by index in a table without a prototype, never in a `Map`, whose methods are the page's (SR-D L2: a page's
wrapper of `Map.prototype.set` got the login and the password). A sign-up whose form comes
back with every field empty, the agent's e-mail included, and no message reads `signup_unclear`, detail `form_reset`
(the bench's F28: sites that made the account and emptied the form without a word), not `signed_up`: a site that
empties its form after a refusal it does not explain reads the same, and a wrong `signed_up` costs more. A login whose
password round ends on the site's login step drawn anew (its login field, or one with the same `id`, `name`, `type`
and `autocomplete`, empty, no password field and no log-out control: the bench's F25) is `login_rejected`, detail
`login_step`, when no request followed the send, else `timeout`, detail `login_step`, never `rejected` (which tells the
owner the stored password is wrong) or `done`; a site that answers a wrong password by restarting its flow no longer
reads as a refused password, the price of not calling a bot check or an expired step one. A login whose password
round ends on a page that offers a log-in (a shown link or control that reads so) and shows no log-out control is
`timeout`, detail `logged_out`, never `done` (the bench's F20 generalised: a wrong password that led to a home page
read `done`); a logged-in page that draws its log-out control only on demand and shows a log-in control anyway (a
consent page in front of the account, another account's "Log in") reads so too, and the agent is told the login could
not be completed rather than that it went through. A password round that no request followed (EF7, SR-D I2) never
reads `rejected`, also when the page emptied its fields or showed a message: `timeout`, detail `no_request`; and one
whose form stays beside a challenge that came up after the send (a challenge provider's request or a new frame of one:
the bench's F34, where the challenge held the send) and no error message of the site is `captcha`, detail
`password_form`; with the site's error message ("Incorrect password", a challenge drawn only after it) it reads
`rejected` as before (SR-D L1). A site that asks for a challenge after a wrong password without any message still
reads `password_form`, whose sentence asks the owner to check the stored password first and the agent not to log in
again before that. An interim answer is never `done` or `signed_up` (EF8, the bench's F33: a wrong password whose
first post met a 429 rate limit's challenge page read `done` on that page; the challenge then posted the form again,
and the site's answer was the form with its error): a new document since the send that came with an HTTP error status
(its navigation's `responseStatus`, 400 or more, which Chromium and Firefox expose) keeps the watch going and is
`timeout`, detail `error_status` (a sign-up's `signup_unclear`, with a sentence of its own), when nothing else came by
the end, on another origin too and after a login-only round (never `login_sent`). The fill's own document never counts
(SR-D L1: its status predates the send; a single-page app served with a 404 logs in on it), and a next page that never
finishes loading still reads `done` (SR-D L1: a real login must never lose its tab, a bank's least of all). A sign-up whose send leads to a bare
answer document, not a page (a JSON or text body: the bench's F36, a 403 `{"success":false}` that read `signed_up`
because no form was left), is `signup_unclear`, detail `raw_answer`, the record kept: a site that answers a sign-up it
made with a bare `{"success":true}` stays unconfirmed until a login proves it. The agent's tab is closed on
`raw_answer` (SR-D I3): such a document may echo the posted fields, the new password included.

### 4.21 Export to 1Password (v1.4)

The iPhone app moves logins to 1Password (or another app that imports) through the system's Credential Exchange
(PROTOCOL §5, "Exports"; family-hub's SECURITY.md). The plaintext exists only on the phone, after one Face ID, for the
logins the person ticked, and leaves it only through the system's export to an app the person picks in the system's
sheet; no MCP tool, no web. vault answers the list and the records' bundles to the hub, which hands them to the app's
session only: nothing vault did not already send in every confirmation. A lying vault or hub can withhold, reorder or
substitute bundles within the logins the person ticked: only bundles this phone signed open, and another of the
person's own bundles carries its own bound site, so a password still goes to its own site's entry. A substitution
swaps the **credential**, not only the title (SR-A I1): another of the person's own logins leaves the phone, to the
app the person picked in the system's sheet (usually 1Password; a hostile importer the person picks there gets that
login). A login that needs a short name (PROTOCOL §4.3) is exported too, with `expect` of its site only. A plain post
of the action (an old app, the web) is refused.

## 5. Not covered (accepted)

- A compromised browser, Paseo daemon, Mac session or server at the moment of a fill: that site's login and session.
- A malicious agent with a shell (or any program running as the person): the logins the person approves for it
  (4.19).
- The session after a login, until the agent logs out.
- A person who approves a request they did not start, or a pairing they did not start: the phone approves a pairing
  only when its key matches the code the person scanned or typed on that phone, but a stranger's QR the person scans
  matches too (QR-jacking, 4.13).
- A vault or hub compromised during a pairing: it can pair a receiver with a phone key of its own (4.4, 4.5, D7), and
  then log that Mac's agents into accounts it controls without a prompt on the phone; no value of the person's, and
  the real phone is refused, visibly.
- After a login is handed over, what the site keeps in page memory (4.2, §1).
- A sign-up's new password, to an agent that planted a listener in its own tab before it called `vault_signup`, or
  that reads the page's memory afterwards: the fill happens in that tab (4.20).
- A lying vault or hub that has the person approve a sign-up sheet with a login it controls under a stored record's
  site and alias: later logins of that record go to its account (4.4, SR-A L4).
- A copy of the browser module's sealed receiver, made from its volume and KEK (by the hub's deployer, the server's
  root, or from a backup that holds the volume and the deployer's secrets): the login and password of every login the
  person approves to that receiver while the copy runs, not only the module's sealed data; the tripwire catches it
  only when both copies answer one request (4.17).
- An assistant can tell from the time to `expired` of a login nobody answers whether an alias or a unique site exists
  (4.15): a name, never a value.
- Cross-origin login iframes in the Paseo browser (filled by the stage-4 server browser only).
- Metadata in vault: which sites, which receiver, when.
- Sites that need a one-time code: the person gives it (no seed is stored).
