# Changelog

## [Unreleased]

## [1.6.0] - 2027-01-02

- **When an assistant asks which login to use, the Vault tab shows it as the attention card**, not as a list of logins
  put in above everything. **Choose a login** opens the logins in a sheet, with "None of these"; the same sheet opens
  from the request's row in the activity.
- A computer that restarted and waits for an approval says so on its own row under Connections.
- After a restart of the module a connection is shown as it was last known, with when it was seen, not as offline for a
  moment.
- A login that joins a row of the activity ("logged in (2)") leaves the row in place.
- The sheet of **Edit** has the title of its button.

## [1.5.1] - 2026-12-31

- The Vault list shows the newest activity first: a login made by a sign-up, or used last, is on top.

## [1.5.0] - 2026-12-26

Needs Family Hub v1.21.0, the hub with mints and exports (and v1.20.0's `usage`): the manifest's `exports` is refused
by an older hub. A new
write tool (`vault_signup`) keeps every connection (only a removed tool revokes them). `vaultd` changes (the sign-up's
pre-check and mode): the Paseo plugin's update rebuilds it, and macOS asks once more for the Keychain item.

- **`vault_signup`**: an assistant creates the login of a new account. It fills the sign-up page in its own tab up to
  the new password and calls `vault_signup` with the site, the login, the receiver and its target (and optionally an
  alias and the password's length and symbols). The receiver pre-checks the tab (the right site, a sign-up form, the
  login field empty or equal to the login, the password field's rules) before the phone rings; vault asks the phone
  to **mint** the login ("Create a login on example.com?"): after Face ID the phone makes the password, seals the
  record's bundle to itself and the same values to the receiver; vault keeps the bundle as a new record, and the
  receiver fills the login and the password in the agent's tab, sends the form and empties it. The assistant never
  sees the password. New statuses `signed_up`, `signup_unclear`, `no_signup_form`, `login_mismatch`,
  `password_rules`, the failure `receiver_outdated` (a receiver from before sign-ups, refused before the phone rings)
  and the error `too_many_records`; logins and sign-ups share every limit (PROTOCOL §6.7, §7.4).
- **The sign-up's record**: marked `unconfirmed` until the site took the password, then `new` for a day; its page says
  who created it through which receiver (`Created`) and, while the site did not show that it took it, what to check.
  A new attempt for the same site and login gets its own alias (`example.com-2`) and replaces an unconfirmed one only
  once a login with it went through (its first `done`; SR-C L2: a `signed_up` reading no longer does, since a site that
  took the earlier attempt may answer a later one with a page that reads so); that `done` also deletes another attempt
  that read `signed_up` (SR-D L1). A sign-up never moves `recent`. The activity has the new words. An approval on another
  iPhone than the one the receiver was paired with ends `device_changed` before anything is saved; a receiver's
  `timeout` (nothing filled) deletes the record; an unconfirmed record makes an older login of the site need a short
  name only when it could stand in for it (the same site text). The page's `pattern` never goes to the phone (the
  receiver checks it at the fill).
- **Move to 1Password**: a login page's action and, with logins, the screen's **Move to 1Password…**; the iPhone app
  runs them (one Face ID, the system's export sheet). The module answers the hub's new `POST /hub/v1/tab/export` with
  the list of logins or their bundles; an app or the web that runs no exports gets "Moving logins to 1Password works
  in the Family Hub app on an iPhone with iOS 26." (manifest `exports.login`).
- **The receiver API**: a sign-up's `key_needed` carries `mode`, `site` and `login`; its `key` echoes `mode` and
  carries the field's `rules`; a sign-up may `report` its pre-check's refusal while still in `keying`. The envelope's
  context carries `"mode":"signup"`; a login's is unchanged.
- **`vaultd`**: runs the pre-check (only for a target the agent bound with `vault_target`, at most 8 s, two at once),
  publishes the sign-up's key with the rules or reports the refusal, and passes the envelope's mode to the fill (the
  Paseo backend's sign-up mode: the form of the agent's own tab, THREATS 4.20). It fills in sign-up mode only an
  envelope the phone marked as a mint's, opened with the key of that sign-up and target: a stored login never reaches
  the agent's tab (`envelope_invalid`, detail `mode` or `target`). A login refuses a form the sign-up rule takes on
  positive evidence (a one-field registration form), and the paste's clipboard data goes through the checked
  builtins.
- **The fill engine after the bench's first live wave** (EF1): a page builtin the site replaced (a tracking script's
  wrapper of the value setter, a hook hidden by a replaced `toString`, a `Proxy` that prints native code) is taken
  from the pristine realm, the value path's too, instead of refusing the fill (`page_builtins` stays where no
  pristine builtin can stand in: no trusted realm, the page's own promises); the pristine realm is built and marked
  without the page's `setAttribute` (a script-address rewriter refused whole shops); a `new-password` field is a
  current-password one only by its label, never its id or name; a login form whose `new-password` sits beside a
  log-in heading or a forgotten-password link is filled as a login; a challenge after a send (a captcha's frame or
  widget, a "verifying your request" interstitial) makes a sign-up `signup_unclear`, detail `captcha`, never
  `signed_up`; the login's page wait takes a failed snapshot again within its 10 s.
- **A login that meets a challenge** (EF1b): when the site answers a login step or a password step with a "verify you
  are human" check and asks for nothing else, the login ends with the new status `captcha` (receiver outcome
  `captcha`, detail `login_step` or `password_step`), never `done` (which marked the login used and confirmed a
  sign-up's unconfirmed record), `login_sent` or `login_rejected`. `vaultd` hands its tab over as after `login_sent`,
  so that the owner can solve the check there; `vault_wait` says that a person must solve it, that nothing more was
  tried and not to log in again (with the browser module: `browser_handoff`); the login is not marked used and a
  sign-up's record stays unconfirmed; the activity shows it as needing attention, in 14 languages. A `vault` before
  this version refuses the outcome, and `vaultd` sends it again as `login_sent` (its tab kept, detail `captcha`).
- **Angular (zone.js) pages are filled** (EF1b): the page function no longer needs the page's global `Promise` and its
  promises' `then` to be native (zone.js replaces the one and patches the other, so every Angular site was refused
  `page_builtins`). Its awaits run on its own realm's intrinsic promises, which never look `then` up: the pauses are
  made with the intrinsic `Promise`, the key and the plain text come from that realm's `crypto.subtle` (also for a
  form in a frame), and each of those promises is checked right before its `await`; a `Proxy` put in place of the
  intrinsic's `constructor` is still refused (THREATS 4.2, "The awaits").
- **The fill engine after the bench's second wave** (EF2): after a native POST the filled fields are emptied without
  events (a page that checks its fields once submitted marked the emptied password invalid while the next page
  loaded, and the browser module read that as `signup_unclear`/`field_error` or `rejected` for a sign-up or a login
  the site took); a sign-up the site answers with its login page ("confirm your e-mail, then log in", or "that e-mail
  is registered") is `signup_unclear`, detail `login_page` (no longer `asked_again`), and one whose password step is
  followed by another step (a username, a birth date) is `signup_unclear`, detail `next_step`, never `signed_up`; a forum's sign-up form (a `current-password` field named
  `new-account-password`, its "Sign Up" below the form) is filled and sent; a login form beside a registration form
  that asks for no password is `no_signup_form`, detail `no_password` (the site makes the password); a login step the
  site answers with the same step on a new page, its login field marked invalid ("couldn't find that username"), is
  `login_rejected`, detail `login_error`, no longer `login_sent`.
- **The fill engine after the bench's site campaign** (EF3): a sign-up the site answers with the new account's page (a
  password change form beside a log-out control) is `signed_up`, detail `account`, no longer `asked_again`; while the
  same document still shows a password field the sign-up's watch waits for the next page or its end (a page that
  re-renders its form before it sends it, read in the browser module's waiting document, ended `asked_again` 2.5 s
  after the send while the site went on to its code step); a field of the agent's part marked invalid beside the form
  ("username is not available", also Bootstrap's class `is-invalid`, which now marks a field invalid for every
  reading) is `signup_unclear`, detail `field_error`, also beside a challenge; a challenge whose response field holds
  the provider's token (solved) is no challenge any more; a login form whose only send control is a `type=button`
  "Log in" beside a show-password button (outside the field's wrapper) clicks "Log in" instead of submitting the form
  by GET (`no_login_form`/`form_method`, nothing sent): a button labelled show, hide, back or cancel is never the form's
  only control.
- **A late page function never fills** (EF4): every round of a fill has a deadline (a login's 8 s, a sign-up's 11 s
  from the arm: a sign-up waits 8 s for the page function's result, a login 5 s) and `vaultd` waits for the result
  until it has passed; its clear sets a cancel mark. The page function checks both before it decrypts, before each
  field and right before it sends, and once either has passed it empties what it filled and stops; `vaultd` reports
  that as `timeout`, detail `page_late` (a sign-up's record goes: nothing was sent). Until now a page busy with its own
  work (or another heavy tab of the site) could hold the function past the wait, and it filled and sent the form after
  `vaultd` had reported `signup_unclear` and emptied the agent's tab.
- **The fill engine after the campaign's next findings** (EF4): a page whose consent manager wraps `createElement` and
  `appendChild` (it blocks scripts and frames until consent) gets its pristine realm by a frame parsed into place, so
  its wrapped event methods and timers no longer refuse the fill (`page_builtins`); a login form with no control of its
  own is sent by the control its `form` attribute ties to it ("Log In" beside a forum's form), no longer by
  `requestSubmit()`, which sent it natively to an address that only leads home (`done` for a right and a wrong
  password alike); a sign-up's second step that says no sign-up but keeps its submit control disabled until a username
  is given is `signup_unclear`, detail `next_step`, no longer `signed_up`.
- **The fill engine after R1's comparison with v1.4.0 and the campaign's next findings** (EF5): logins v1.4.0 filled
  and the engine since EF1/EF4 refused fill again. The pristine frame is proven without calling a function of the page
  (its window is the one new child of the form window at an index, never the page's `contentWindow` getter), and the
  page's builtins it is made through only need to be native, as in v1.4.0: a `Proxy` or a bound function there (an
  anti-fraud kit's `getOwnPropertyDescriptor`, `Reflect.apply`, `createElement`...) beside an ordinary timer
  wrapper no longer refuses the page `page_builtins`, and when the page's `Reflect.apply` or
  `getOwnPropertyDescriptor` is such a hook, the frame's serve every later call, so the hook never gets a value (until
  now, without a frame, a `Proxy` of `Reflect.apply` was called with every value, as in v1.4.0); a page whose consent
  manager wraps every way to add a node it knows of, the parser's too, gets its frame by a range that surrounds it; a
  login's password step in round 2 that sets `new-password` beside a "Next" button, nothing on it reading as a log-in,
  is filled (it was refused `no_login_form`, detail `signup`; a one-field registration form is still refused in round
  1, and in round 2 when a heading, control or path reads as a sign-up); a page with no frame and a replaced
  `Date.now` counts its round's deadline by its native `performance.now`, no longer refused. Sign-ups: a one-page
  sign-up whose only password field says `current-password` takes the new password when the form is plainly a
  sign-up (its control, the page's path or title; no log-in heading or forgotten-password link), no longer
  `no_signup_form`, detail `current_password`.
- **A challenge that refused the send** (EF5, bench F24): a sign-up answered with the form again and the site's
  message that its challenge refused it ("There was an error validating recaptcha", "verify that you are not a robot":
  an error message without links or controls that names a captcha) ends `signup_unclear`, detail `captcha`, no
  longer `asked_again`; a login step answered so ends `captcha`, detail `login_step`. The words count as whole words
  only (SR-C L4): a Ukrainian or Polish maintenance banner ("технічні роботи", "roboty serwisowe") is no challenge;
  German "kein Roboter" still is (SR-D I3).
- **After the security review SR-C**: a page with an element named "1" and no frame (a numbered step) gets its
  pristine realm again (the proof read past the window's children into its prototype chain, and such a page was
  refused `page_builtins` beside an ordinary timer wrapper); a page that removes the pristine frame (an iframe
  blocker) ends `backend_unavailable`, detail `page_builtins`, nothing sent, instead of stalling until `vaultd` kept
  the sign-up's record as if the form had gone out; the paste imitation's event dictionaries have no prototype, so a
  getter a page put on `Object.prototype` never runs with a value; a sign-up's `drop_unread` is judged after the
  cancel mark, by one more read of the slot.
- **Outcomes that claim no more than the receiver saw** (EF6, the bench's F25, F27, F28 and F20's class): a send that
  nothing answered (no navigation, no request of the page, every filled field as it was, no error) ends a sign-up
  `signup_unclear`, detail `no_effect` (the record kept), and a login `not_accepted`, detail `no_effect`, no longer as
  if the site had answered (`form_stays`, `rejected`); a field a framework emptied right after the fill gets its value
  once more before the send, and a password field the page cut to another length is `not_accepted`, detail
  `value_reset`, nothing sent; a login whose password round ends on the site's login step drawn anew is
  `login_rejected`, detail `login_step`, when nothing followed the send, else `timeout`, detail `login_step`, never
  `rejected` ("password refused") or `done`, and after the login step alone `login_rejected`, no longer `login_sent`; a
  login whose password round ends on a page that offers a log-in and shows no log-out control is `timeout`, detail
  `logged_out`, never `done`; a password field shown again without its mark in the same document (a page that patched
  its form, a document waiting for the next one) is no longer `rejected`, detail `asked_again`, before the page moved;
  a sign-up whose form comes back with every field empty, the e-mail too, and no word is `signup_unclear`, detail
  `form_reset`, no longer `form_stays`. `vault_wait` tells the assistant those two sign-up details apart: after
  `form_reset` to look for a confirmation e-mail or try `vault_login`, after `no_effect` that the site may not have the
  form.
- **A send control the bench met** (EF6, F27): a typeless "More..." button inside a consent box's label is no longer
  pressed as the form's send control when the form has its own. A form without a control of its own is still sent
  with `requestSubmit`, never by a control beside it that reads as nothing (SR-D M1); a step whose page ignores that
  reads `signup_unclear`, detail `no_effect`.
- **After the security check SR-D**: in a sign-up, once the form's control was clicked, the receiver never says
  "nothing sent" (a click that turned the password field into text, a GET or off-site submission stopped after the
  page's own handlers ran: `signup_unclear` with that detail, the record kept, where it was deleted); the one refill
  keeps its values in no structure a page can reach; `vault_wait` says for a login's `login_step` that the site
  showed its login step again and for a login's or a sign-up's `no_effect` that the site may not have received the
  form, no longer that nothing was sent.
- **A login held by a challenge is not a refused password** (EF7, bench F34): a password round whose form stays
  beside a challenge that came up after the send, with no error message of the site, ends `captcha`, detail
  `password_form` (the tab handed over, a sentence of its own: the site may not have taken the password; the owner
  checks the stored password before another login), and one that no request followed ends `timeout`, detail
  `no_request`, never `rejected`; a wrong password the site answered with its error message and a challenge drawn
  after it stays `rejected` (SR-D L1).
- **A bare answer is not a sign-up** (EF7, bench F36): a sign-up whose send leads to a JSON or text document (a 403
  `{"success":false}`, "Forbidden") ends `signup_unclear`, detail `raw_answer` (the record kept, a sentence of its
  own, the agent's tab closed: such a page may echo the posted fields), no longer `signed_up`.
- **An interim answer is never a login** (EF8, bench F33): a new document after the send that came with an HTTP error
  status (a 429 rate limit's challenge page, which posts the form again once it passes) keeps the watch going; the
  site's answer after it decides (a wrong password: `rejected`), and one still there at the end is `timeout`, detail
  `error_status` (a sign-up's `signup_unclear`, with a sentence of its own: check the mail or try the login), never
  `done`, `signed_up` or `login_sent`, on another origin too. The fill's own document never counts (SR-D: a
  single-page app served with a 404), and a next page that never finishes loading still reads `done`.
- **Paseo plugin 1.5.0:** `vaultd`'s sign-up pre-check and mode, the fill engine above.

## [1.4.0] - 2026-12-25

Needs Family Hub v1.20.0: the manifest declares `usage`, which an older hub refuses. The module changes; the Paseo
plugin and `vaultd` do not, so updating the plugin is optional. No MCP tool is added or removed, so updating keeps
every connection.

- **Usage for the hub's Resources page.** `usage: true` and `GET /hub/v1/usage` (scope `usage`): the bytes the module
  keeps for each account (its people's documents, its data key and its bound pairings, as stored) and for no one
  (pairings not bound yet). Sizes only, never content; a scan answers for 5 minutes.
- **Paseo plugin 1.4.0:** the version only; no change of its own.

## [1.3.1] - 2026-12-24

The module changes; the Paseo plugin and `vaultd` do not, so updating the plugin is optional (an update rebuilds
`vaultd` from the same code, and macOS asks once more for the Keychain item). No MCP tool is added or removed, so
updating keeps every connection.

- **The module says its own version.** Its log banner and its MCP server's version said 1.0.0, a constant the releases
  never changed, so 1.3.0 ran as "1.0.0". The version now comes from the build's `-X main.version`, else from
  `version:` of the embedded `hub-module.yaml`, the one place a release changes it.
- **Paseo plugin 1.3.1:** the version only; no change of its own.

## [1.3.0] - 2026-12-24

The module changes, and the Paseo plugin only in its pairing text; `vaultd` does not. No MCP tool is added or removed,
so updating keeps every connection.

- **Receiver mode `sealed`** for a receiver on a server whose identity key, capability, pinned phone and instance id
  are sealed at rest: the browser module's main process, one receiver per person, which must survive restarts and
  updates without asking anyone again. `pair_start` takes `mode: "sealed"`; its pairing hands out no re-pair ticket
  and `repair` is refused for it (`403 denied`, nothing asked, nothing revoked), so there is no re-pair confirmation a
  ticket holder could raise and no denial that could revoke it. Its row and page show the server icon; online,
  offline and needs approval read as for every receiver.
- **Tripwire rule 5 and a stable instance id.** A sealed receiver sends one instance id for good, kept in its sealed
  state, so a restart or a swap of its process is one instance; another id calling in turns with it still revokes the
  receiver. A copy of the sealed state made with the module's KEK (the hub's deployer holds it, and so may a server
  backup that holds the module's volume and the deployer's secrets) carries the same id, is caught only by two keys
  for one request (rule 1), and receives the logins the person approves while it runs, not only the sealed data:
  accepted, and written down (PROTOCOL §8.10, THREATS 4.17). Two processes of one sealed receiver must not poll at
  once.
- **`vault_wait`'s `done` without a tab** now says `Logged in: the receiver filled and sent the form in the browser.
  Check the page. Log out of the site when you are done.` It said "in a tab of its own and reloaded your tab", which
  is wrong for a receiver that fills in the agent's own tab, such as the browser module.
- **`needs_code` and `login_sent` without a tab on a `browser:` target** say that the page stays open in the owner's
  browser session: continue in that tab, ask the owner for the code or call `browser_handoff`, and do not open the site
  again. Paseo targets keep today's sentences (the receiver closed its tab; open the site again).
- **`vault_login` to the browser module while it does not poll** (it polls only while the person's browser session
  runs) answers `receiver_offline` with `Receiver “<name>” is starting, or its browser session is not running. Start
  the browser session (browser_start) or try again in a few seconds.` A request on a `browser:` target whose receiver
  stopped answering ends `receiver_offline` with `The browser's receiver stopped answering, so nothing was filled.
  Check browser_status: if the browser session ended, start it again (browser_start) and repeat the login
  (browser_login, then vault_login).` Paseo and `vaultd` targets keep "Ask the owner to start it" and "Ask the owner to
  check that it is running".
- **Both ways to a target in the assistant's texts:** the tool descriptions of `vault_aliases` and `vault_login`, their
  argument help, `target_invalid`, `target_gone` and the "no receiver is paired" text name Paseo's `vault_target` and
  the browser module's `browser_login` (and its Browser tab, Connect to Vault).
- **Keychain and memory receivers are unchanged**: a memory receiver still gets its ticket and re-pairs, a keychain
  one never does.
- Docs: PROTOCOL §8.10 (sealed receivers), §9.1 (memory mode is for tests or a server that keeps nothing sealed; the
  browser module does not run `vaultd`), §9.6 (the browser-module backend stays a stub), THREATS 4.17 rewritten to
  the built design (the browser module's main process is the receiver, sealed under its KEK, no re-pair after a
  restart), 4.5, 4.6, 4.7 and §5 (a copy of the sealed state).
- **Words for every kind of receiver.** The Connections row and the pair form's title are **New connection** (was
  "Connect a computer"); the form says the code is in Paseo on a computer (Vault → Connect) and in the Browser tab,
  and its field is **Connection code**. A login confirmation reads `Through: <name>` (was `Computer: <name>`), the
  activity's offline word is **didn't answer**, and the pairing refusals no longer speak of a computer. In all 14
  languages. The Paseo plugin's pairing screen names **New connection** (en, ru, uk).
- **The re-pair row's icon** is the receiver's own (the Connections row's), no longer always a laptop.
- **The browser module's receiver has a readable name.** A sealed receiver of the browser backend pairs with a slug
  (`browser`); the tab, its page, the re-pair row and the activity now show it as **Browser (<person>)** in the
  person's language (Браузер, Przeglądarka), with the display name the hub sends in the identity. Other receivers
  keep their names. A login confirmation reads `Through: Browser` for it (it goes to that person). A look-alike
  shows its name too (`Browser (<person>) · browser-2`): when its name is not `browser`, or when the person has two
  such receivers (SR3-module L5).
- **A call without `Accept-Language` keeps the person's language.** A tab or form call that sends none speaks the
  language the person last read the screen in and leaves it saved, instead of turning it (and the confirmations
  written later) to English.
- **A code typed with 0 and 1 for O and I pairs.** The pair form reads the digits 0 and 1 as the letters O and I
  (the code is base32, which has neither digit), as it already ignores spaces, dashes and case. Codes as shown never
  change.

## [1.2.1] - 2026-12-20

The module does not change (updating it is optional); update the Paseo plugin to 1.2.1 (it rebuilds `vaultd`: macOS
asks once more for the Keychain item, click Always Allow).

- **Logins work again with Paseo 0.22.** Paseo 0.22 moved its agent MCP endpoint to `/_internal/mcp/agents`; the old
  `/mcp/agents` answered `vaultd` 404, and every fill ended `target_gone`/`list_tabs` with the tab still open.
  `vaultd` now calls the new endpoint on Paseo's owner socket (`$TMPDIR/paseo-<uid>/owner-<hash of Paseo's
  home>.sock`, or under `$XDG_RUNTIME_DIR/paseo`), where Paseo takes a caller without an Authorization header as the
  owner acting for `?callerAgentId=`. No credential is read or sent any more.
- **The socket is checked before every fill and before every connection:** a socket of the user with no access for
  group or others, in a directory of the user with none either, neither of them a link. A missing socket (Paseo not
  running) or one that fails a check ends the fill `backend_unavailable`/`paseo_socket`; the status says
  `paseo_unavailable`.
- **A 404 from Paseo is a refusal** (`backend_unavailable`/`paseo_auth`, the plugin says to update it), no longer
  `target_gone`: it means the agent endpoint is turned off or moved, not that the tab is gone. An agent Paseo does not
  know (closed or archived) still ends `target_gone`.
- `vaultd run` loses `--paseo`: `--paseo-home` names the socket. The plugin resolves Paseo's home as Paseo does
  (`PASEO_HOME` with `~` expanded, resolved; else `~/.paseo`) and passes `TMPDIR`, `TMP`, `TEMP` and
  `XDG_RUNTIME_DIR` to `vaultd` as Paseo has them.

## [1.2.0] - 2026-12-16

Needs Family Hub v1.15.0 (leads, previews, taps, field help and confirmations in place): the module sends them,
and a hub that predates them refuses its tab. No MCP tool changes, so updating keeps every connection.

- **The screen reads like an iPhone list.** Connections first, with the computer's state and an always present
  **Connect a computer** row; logins by last use (4, then "Show all") with a coloured monogram and "place · hint"; the
  activity of the last 24 hours (3, then "Show all"), merged, worded for people with a status symbol and the asker's
  name, never a failure code. One header button, **Add a login**; an empty vault shows two first steps.
- **Pages.** A login's page: Show on iPhone, Use next, Edit, Delete login, the last login, whether assistants use it
  next, its sites and hint. A computer's page: when it was connected, what it works through, its last login, Forget
  login choices and Disconnect. No key fingerprint on the list or the pages.
- **Confirmations open in place.** Show on iPhone, a pick and the pair form tell the app which confirmation to open.
- **Forms.** No descriptions on add and edit (the app says where the sealed fields live), labels Username and Hint, a
  help line under the site, the short name and the hint; pair is **Connect a computer** with the computer's path.
- **One verb.** Connect and Disconnect on every screen, phone and Mac, in all languages.
- **Change a login after one Face ID (sealed prefill).** The edit form prefills the site, the short name and the hint
  as the stored bundle carries them, and offers that bundle so the iPhone can fill the username and the password; not
  for a login that needs a short name, nor after a rename that kept the bundle (the new `drift` flag). Only a new
  bundle replaces the login: without one an edit is a rename, and another site is refused ("To change the site, enter
  the username and password."); a site an older app stored without `https://` still counts as unchanged.
- **Edit help on the password.** A line in 14 languages: leave the username and password empty to keep them, fill in
  both to replace them (a partial fill replaces the login whole; App Store 1.0.0 does not show the line).
- **Paseo plugin 1.2.0:** the pairing card quotes the phone's path and shows the code in four groups; Connect and Disconnect.

## [1.1.8] - 2026-12-16

The module does not change (updating it is optional); update the Paseo plugin to 1.1.8 (it rebuilds `vaultd`: macOS
asks once more for the Keychain item, click Always Allow).

- **Sites with an error-monitoring SDK no longer refuse the fill (`page_builtins`).** Such SDKs wrap
  `addEventListener`, `removeEventListener` and `setTimeout` and replace `Function.prototype.toString` to hide their
  wrappers. The fill now judges builtins with the `toString` of a fresh hidden `about:blank` frame, and takes the
  wrapped ones that never see a value from that frame. A hook on the value path (`decode`, `JSON.parse`, the value
  setter, `crypto.subtle`...) is still refused, now also when a replaced `toString` hides it. A page whose frame
  cannot be verified is checked exactly as before.
- **A sign-up form is never filled.** When an unknown login brings up a sign-up form after a "Continue" step (names
  and a new password), or the page is a password-change form, the fill ends `no_login_form` (detail `signup`) and the
  password never goes into it. A login form that only marks its password field `new-password` still fills.
- **Paseo plugin 1.1.8:** rebuilds this `vaultd`; no behaviour change of its own.

## [1.1.7] - 2026-12-14

The module does not change (updating it is optional); update the Paseo plugin to 1.1.7 (it rebuilds `vaultd`: macOS
asks once more for the Keychain item, click Always Allow).

- **A code entered box by box is a code step.** A row of 4 to 8 digit boxes (`type=tel` or `number`, numeric, or one
  character each) now reads as a one-time-code field even when the boxes carry no `maxlength` or `autocomplete`, as a
  real sign-in widget draws its two-factor step: the fill ends `needs_code` at once instead of `done` after the whole
  watch. Two phone fields among other fields are still no code.
- **Paseo plugin 1.1.7:** rebuilds this `vaultd`; no behaviour change of its own.

## [1.1.6] - 2026-12-14

The module does not change (updating it is optional); update the Paseo plugin to 1.1.6 (it rebuilds `vaultd`: macOS
asks once more for the Keychain item, click Always Allow).

- **`vaultd` fills a sign-in widget in a same-origin frame.** When the top document has no login field, the login
  opener and the fill function look into frames of the same origin (depth 3 at most) and fill there; the drop input
  still goes into the top document, where Paseo's snapshot shows it. A frame of another origin, and anything inside it,
  is never entered: a cross-origin login frame still ends `no_login_form`. The opener no longer clicks an element that
  holds an iframe (the widget's wrapper looked like a login control).
- **A later step's password field kept in the page is not filled early.** A field clipped to nothing by a collapsed
  `overflow: hidden` wrapper is not visible, for the fill and for the watch: a two-step widget gets the login first,
  then the password once the site opens that step.
- **"Continue" next to "Sign in with Passkey" is the button.** In a form or widget without a submit control, a button
  labelled as a stop word (a passkey login, sign up) no longer counts as the only button.
- **A login form the snapshot does not show is still found.** When none of the snapshot's text boxes arms (a search
  box at the top, the form in a frame), each round runs the fill function once more without an element.
- **Paseo plugin 1.1.6:** rebuilds this `vaultd`; no behaviour change of its own.

## [1.1.5] - 2026-12-13

The module does not change (updating it is optional); update the Paseo plugin to 1.1.5 (it rebuilds `vaultd`: macOS
asks once more for the Keychain item, click Always Allow).

- **`vaultd` no longer needs a text box in Paseo's snapshot before it looks for a login pop-up.** Paseo's snapshot
  leaves out fields with opacity 0 and is cut after about 1500 nodes, so on a long page it could show no text box at
  all although the page had a login control: the fill ended `no_login_form` with detail `no_textbox` before the login
  opener ran. Now, once its tab is on an allowed origin, `vaultd` waits at most 3 s for a text box and then lets the
  login opener and the fill function decide from the page itself; when the snapshot shows no text box, the fill
  function runs in the top document. `no_textbox` is no longer sent.
- **The drop input comes first in the page.** The hidden file input that takes the encrypted values is now the body's
  first element, so a snapshot cut on a long page still shows it and the upload reaches it.
- **A slow page gets its time.** When the login opener finds no login control, or several, `vaultd` clicks nothing
  but still watches the page for up to 6 s for a login field before it ends `no_login_form` (`no_trigger`,
  `many_triggers`): a page that draws its form late is filled.
- **Paseo plugin 1.1.5:** rebuilds this `vaultd`; no behaviour change of its own.

## [1.1.4] - 2026-12-13

The module does not change (updating it is optional); update the Paseo plugin to 1.1.4 (it rebuilds `vaultd`: macOS
asks once more for the Keychain item, click Always Allow).

- **`vaultd` opens a login pop-up.** When the page shows no field a fill can take, `vaultd` looks for the site's login
  control before any value exists in the page: by its code attributes (`id`, `class`, `name`, `data-*`, a link's path
  and hash, read as words: `login`, `signin`, `auth`, …) or by its visible label (log-in words adapted from DuckDuckGo
  autofill for English, Italian, German, Dutch, French, Spanish and Swedish, plus Polish, Russian and Ukrainian), never
  one that reads as log out, sign up, forgotten password or a social provider. It clicks it only when there is
  exactly one, never a link to another origin, once per fill, waits up to 6 s for the login field and fills as usual.
  Otherwise the fill ends `no_login_form` with detail `no_trigger`, `many_triggers` or `trigger_no_form`.
- **A search box is never a login field.** A field of type search, in a search form, or named or labelled as search
  is never filled; without a password field only a field that reads as a login, or the only field of a form with a
  submit control, is.
- The word lists live in one file (`js/words.json`); the DuckDuckGo-derived patterns keep their Apache-2.0 notice in
  `third_party/duckduckgo-autofill/`.
- **Paseo plugin 1.1.4:** rebuilds this `vaultd`; no behaviour change of its own.

## [1.1.3] - 2026-12-12

The module does not change (updating it is optional); update the Paseo plugin to 1.1.3 (it rebuilds `vaultd`: macOS
asks once more for the Keychain item, click Always Allow).

- **Fix: `vaultd` fills the way a password manager pastes, so a real bank takes the value.** The earlier fill used key
  events with an empty key and a single `insertReplacementText` input; a real bank silently bounced that back to
  the login step. `vaultd` now imitates a Cmd+V paste: pointer mouse events into the field, the `Meta`/`v` key chord
  (no character of a value in any key event), the whole value through the native setter, a `paste` event and an
  `insertFromPaste` input, then the submit button pressed with pointer events. The pauses between the steps are random
  (from the page's `crypto.getRandomValues`), never fixed. The value reaches the page through the native setter and the
  paste/input events, as any real paste does; THREATS 4.2 notes this. Verified against the real login page with a
  made-up login (no password sent).
- **Paseo plugin 1.1.3:** rebuilds this `vaultd`; no behaviour change of its own.

## [1.1.2] - 2026-12-12

For Paseo 0.21. The module does not change (updating it is optional); update the Paseo plugin to 1.1.2 (it rebuilds
`vaultd`: macOS asks once more for the Keychain item, click Always Allow).

- **Fix: `vaultd` works with Paseo 0.21.** Paseo 0.21 closed its agent MCP endpoint (`/mcp/agents`) to callers without
  a token, so every fill failed at its first call (`backend_unavailable`, detail `list_tabs`). Before each fill `vaultd`
  now reads the local credential Paseo writes for local programs (`$PASEO_HOME/local-credential`, new at every Paseo
  start: a regular file of the user, 43 base64url characters) and sends it as a bearer token with every call of that
  fill, still naming the agent whose tab it fills. Paseo 0.20, which writes no such file, is called as before. The
  credential is never logged, reported or shown, and goes only to the Paseo daemon that wrote it: as Paseo's own CLI
  does, `vaultd` sends it only when Paseo's pid file (`paseo.pid`) says that daemon listens on `vaultd`'s `--paseo`
  address. It reads it only from a home directory of the user that others cannot write, from a file with one link,
  and after a refusal (HTTP 401, 403 or 429) it sends nothing more in that fill. New flag `--paseo-home` (default
  `$PASEO_HOME`, else `~/.paseo`); THREATS says that `vaultd` holds owner access to Paseo during a fill.
- **A refusal says so.** When Paseo refuses `vaultd` (HTTP 401, 403 or 429) before any value reached the page, the fill
  ends `backend_unavailable` with detail `paseo_auth`, and the status (`last_error: paseo_auth`) and the plugin say
  "Paseo did not let vaultd into its browser".
- **Paseo plugin 1.1.2:** starts `vaultd` with `--paseo-home`; after `paseo plugin update` it waits up to 10 s for the
  new checkout (Paseo restarts the plugin before it writes the new path) instead of failing with "vaultd's files could
  not be written", and it builds only a checkout of its own version (never the old one Paseo is about to replace); a
  missing checkout is reported as such, with Retry.

## [1.1.1] - 2026-12-12

Update the module first, then the Paseo plugin to 1.1.1 (it rebuilds `vaultd`: macOS asks once for the Keychain item,
click Always Allow). A v1.1.1 `vaultd` still works with a v1.1.0 module: it reports the new outcomes as the nearest
ones that module knows.

- **Fix: a login-only step is no longer reported as a login.** When a site asks for the login first and the password on
  a later step, and the login step did not go through, `vaultd` reported `done` ("Logged in") although the site stayed
  on the login step and no password was ever sent. `done` now means the password was sent and the site no longer asks
  for it.
- **`vaultd` fills like a password manager.** Each field gets what a password manager's autofill sends (click, focus,
  key events, the whole value through the native setter, key events, an `insertReplacementText` input event, change,
  blur), so a site whose controlled inputs compute their state from such events (a React form with an input mask, as
  a real bank's login step has) takes the value. No event carries a character of a value.
- **The value must take, and the form is sent the way a person sends it.** About 150 ms after the fill every filled
  field must still hold a value, and a submit control that is disabled gets up to 2 s to become enabled; otherwise
  nothing is sent (`not_accepted`). The form is sent by clicking its submit control (a form whose only button is
  `type=button` included), `requestSubmit` only when it has none; the destination and method checks stay.
- **Both steps watched from outside the page.** After every round `vaultd` watches the page for up to 15 s: a password
  field that appears after the login step gets the second round, a one-time-code field is `needs_code`, an error
  mark (`aria-invalid`) or a login field that stays is `login_rejected` (the password was never sent), a login step
  after which the site asks for nothing is `login_sent` (an e-mail link, a confirmation in an app; the tab is handed
  over). After the password round, a password field (or the filled login field) still shown, an error mark or a new
  page asking again is `rejected`; the site no longer asking is `done` at once only after a navigation or a route
  change, else after 5 s of the same page. A filled login field never counts as a one-time-code field. Before round 1
  it waits for the page to finish loading. The fill may take 45 s (was 30 s); the module waits 75 s for its report
  (was 60 s).
- **The password goes out once, and only to a password step.** Whether a round fills a password is decided when the
  page is armed: a login-only round's encrypted file no longer carries the password at all, and no round follows a
  password round.
- **No tab with the password in its URL.** Before a hand-over `vaultd` checks the tab's URL; one that carries the
  password (a page that sent its form by GET with its own script) is closed instead (`no_login_form`, `form_method`).
- **Honest refusals.** A click that toggled the password's visibility instead of sending (`wrong_control`) and a form
  the browser would refuse as invalid (`form_invalid`) end `not_accepted`, nothing sent. A control next to a field (a
  show-password or clear button) is never taken for the submit control.
- **Harder to hook.** The page function calls every builtin it uses through natives it checked when armed (the value
  path included: decoding, base64, the promises it awaits) and strips the value copies right after the click. It
  stays a speed bump against a page that knows the code (THREATS 4.2).
- A v1.1.0 `vaultd` reporting a login-only round as `done` (detail `login_only`) is shown as `login_sent`.
- **Three new outcomes** (module and receiver API): `not_accepted`, `login_rejected`, `login_sent`, with their
  `vault_wait` sentences and screen words in the 14 languages; a `login_sent` report may carry the handed-over `tab`.
  The `rejected` sentence now says the password was sent and that nothing more was tried, so retries cannot lock the
  account; the `done` sentence with a tab says the password was sent and asks the agent to check the page (some banks
  still wait for a confirmation in their app).
- **The clear removes value copies.** After every fill the emptying also removes, from the fields it empties, the
  `value` attribute (React mirrors a controlled input's value there) and the `data-*` attributes (input-mask helpers
  keep the previous value there), and empties a field once more without events when the page put a value back.
- **Report fallback.** When a module from before v1.1.1 refuses a new outcome as invalid, `vaultd` sends the report once
  more with the nearest outcome it knows (`not_accepted` and `login_rejected` as `rejected`, `login_sent` as
  `needs_code` with its tab) and the real one as the detail.
- **Paseo plugin 1.1.1:** words for the three outcomes in the recent logins.

## [1.1.0] - 2026-12-12

Needs family-hub v1.12.0 (the hub refuses this manifest before it) and the Family Hub iPhone app 0.8.0 to pair.
vaultd builds from v1.0.0 must update: the v1 pairing is gone. Paseo plugin 1.1.0.

- **Paseo plugin: a hermetic build.** The builder runs `go` with `GOENV=off`, `GOWORK=off`, `GOFLAGS=-mod=vendor`, the
  default `GOPROXY` and `GOSUMDB` and `GOTOOLCHAIN=auto`, so the user's go env file, a parent `go.work` and settings
  such as `GOSUMDB=off` or `-toolexec` cannot change what is built or turn off the toolchain's checksum check. The
  plugin README says which Go is used.
- **Paseo plugin: the phone's key in Details.** When `vaultd`'s status carries `device_fingerprint` (the pinned phone's
  key), **⋯** shows it as "Phone key fingerprint", to compare once with the app's device list; absent, no row.
- **Pairing v2** (the module; needs the family-hub release with trust confirmations, `scan: qr` and `pins: receiver`):
  the receiver starts a pairing (`pair_start`) and shows its key's fingerprint as a code and a QR; the person scans or
  types it in the new form **Pair** on the iPhone; the phone pins the receiver's key with one Face ID (a trust
  confirmation the app checks against the code it just sent), and `pair_wait` hands the receiver its capability and
  the approving phone's signing key, the one key it then takes envelopes from. The receiver's name is its own
  suggestion (the computer's name), made unique. Pending pairings are kept sealed, at most 500, 10 minutes each; a
  person gets 10 codes an hour that match nothing.
- **Removed: the v1 pairing.** The receiver API's op `pair`, the pairing code on the vault screen and its section are
  gone (`pair` answers `404`). **Old `vaultd` builds must update** to pair; receivers paired before keep working, and
  memory mode keeps its re-pair tickets.
- The receiver API now serves ops with an underscore in their name (`pair_start`, `pair_wait`).
- **Re-pair names the phone.** An approved memory-mode re-pair answers `device`, the signing key of the phone that
  approved it, so `vaultd` pins that phone (a new phone or a Face ID reset approved the re-pair).
- **A login goes straight to the phone when exactly one login matches.** `vault_login` by an alias, by `recent` or by a
  site that exactly one saved login names no longer needs the person to pick it first with a receiver that never used
  it: the phone shows "Log in to X?" with the site, alias and receiver, and Face ID approves. The person picks only
  when nothing matches or several logins share the site. What a receiver "knows" now only feeds `vault_aliases`. The
  `needs_name` refusal now also applies to a login the receiver never used. See THREATS 4.3 and 4.15.
- **Hand-over of the browser tab.** A receiver's `report` of `done` or `needs_code` may carry a `tab`; `vault_wait` then
  gives it as `tab` and tells the agent to continue in that tab ("your login tab was closed"). Reports without a `tab`
  keep the v1.0 sentences. A malformed `tab` is refused as an invalid report.
- **`vaultd`, Paseo backend: the logged-in tab goes to the agent.** After `done` or `needs_code`, `vaultd` keeps its own
  tab (emptied as before), closes the agent's login tab and reports the tab's id (`tab` in the report), so a site that
  keeps its session in one tab (a bank) stays logged in: the agent's tab is no longer reloaded. Every other outcome is
  as before. A failure to close the agent's tab does not fail the login (`agent_tab_open` in the log). The fake
  Paseo endpoint models closing tabs and the tab list.
- **Paseo plugin 1.1.0:** installs in a couple of clicks and sets everything up. It builds `vaultd` from the checkout
  it sits in (vendored modules; Apple's Command Line Tools, with an Install button when missing; the Mac's Go, or the
  official Go archive downloaded with a pinned checksum), signs it ad hoc with the hardened runtime, rebuilds only when
  the sources or the plugin's version change, and runs it as its child (`run --parent-watch`), restarting it when it
  exits; a `vaultd` that already answers on the control socket is used instead. The settings screen is one compact
  card per state: preparing, not paired (hub address and Connect), pairing (a QR, the code, a countdown, Cancel),
  paired (online, the last login, Unpair and details under "⋯"); problems are one sentence with their fix; English,
  Russian and Ukrainian. Gone: the name, code and phone fingerprint fields and the phone keys block. RPCs:
  `vault.status`, `vault.pair {hub}`, `vault.pair_cancel`, `vault.unpair`, `vault.install_clt`, `vault.rebuild`. It
  needs the `vaultd` of this release (pairing v2, `--parent-watch`) and Paseo 0.20.3 or later. A pairing that ended
  because vault's answer did not check out (`pair_invalid`) has its own sentence too.
- **Pending pairings never block (SR3 L3).** At the cap of 500, a new `pair_start` makes the oldest unbound pending
  pairing expire (its `pair_wait` answers `expired`) instead of being refused; only 500 bound ones refuse a new one. A
  refresh no longer keeps a pending pairing young. `pair_wait` looks its pairing up before it keeps anything in memory,
  drops its waiter when it returns, and the limiter's keys are swept once a minute, so calls from unknown keys leave
  nothing behind. The store gains `Pairing.Created` and `ExpireOldestPairing`.
- **`pair_wait` answers a change at once.** It holds only while the status equals the one it last answered for that
  code (kept in memory for 2 minutes; `waiting` without one), so a code entered before the first `pair_wait` or between
  two calls shows "Confirm on your iPhone" on the Mac at once instead of after up to 25 s.
- **THREATS** follows the SR3 review: the phone approves a pairing only on a machine match (no comparison by eye),
  what a hub or vault lying during a pairing can still do through D7, the hand-over's page memory (goal 1's limit
  after a hand-over) and back-forward cache, whose phone paired a Mac, QR-jacking ("only scan your own Mac's
  code"), and the time to `expired` as an accepted existence leak (SR3 L1: about 2 minutes for a login that exists,
  5 for a pick).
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
  burst of 9, then one every 2.2 s), and a 429's `Retry-After` honoured (at least 2 s, backing off to 30 s with
  jitter). The limiter keeps two tokens for the calls a person waits on after approving (the poll that brings the
  envelope, the report), so logins one right after the other each end about a second after the approval: the second
  login after a pairing took ~17 s, and a third ran into a per-minute cap, which is gone.
- **Paseo: nothing left in the page history.** The fill function empties the fields it filled when their page is
  hidden, so a login page the browser keeps in its back-forward cache holds no value when the agent goes back in the
  tab it was handed. When the fields cannot be emptied (tried twice), `vaultd`'s tab is closed after every outcome,
  `needs_code` included, and no tab is reported.
- **The pinned phone in the status.** `device_fingerprint` is the fingerprint of the pinned phone's signing key, as the
  app lists the person's devices (the plugin's Details can show it); `vaultd status` prints it as `phone`.
- **A stopping `vaultd` keeps its successor's socket.** It removes the control socket only while the file is still the
  one it made: a `vaultd` the plugin started in its place stays reachable.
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
