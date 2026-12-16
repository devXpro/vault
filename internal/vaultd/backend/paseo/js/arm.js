(el) => {
  // vaultd's fill function (docs/PROTOCOL.md §9.6 steps 4 and 6). vaultd writes CFG for one round: the allowed
  // origins (o), a one-time AES-256-GCM key (k, base64), the round (r), the name of the result slot (s), the label of
  // the drop input (l), the attribute that marks every field it fills (m) and the word lists of js/words.json (w),
  // which the field rule below shares with vaultd's login opener (open.js). No login value is in this text: the page
  // reads them from the file vaultd uploads into the drop input, encrypted under k.
  //
  // It runs in the page's main world, in a tab vaultd opened itself (no agent script ever ran in it). The builtins it
  // needs are taken here, before the values exist, judged by the toString of a fresh about:blank frame (the pristine
  // realm). Those on the value path are refused when a script of the page replaced them with non-native code; the
  // others are then taken from the pristine realm. A page script that ran first could still hide a replacement from
  // that check (docs/THREATS.md 4.2).
  // They are called through the Reflect.apply taken here, never through a method looked up later, so a replacement
  // made after this point (Function.prototype.call, TextDecoder.prototype.decode, the value setter) is never used.
  //
  // The round type is decided here: "armed_password" when a fillable password field is visible (the round fills the
  // password, and the login too in round 1 or when the login field is empty), "armed" for a login-only round, which
  // never fills a password field (one that appears meanwhile is left alone); its drop file carries no password.
  //
  // The form document is el's; without el, the top document when the field rule finds a field there, else the first
  // same-origin frame (depth <= 3) where it does. The drop input always goes first in the top document's body (Paseo's
  // snapshot shows nothing inside a frame); the builtins and the checks below come from the form document's window.
  //
  // Each field is filled by imitating a Cmd+V paste the way a password manager pastes a value: pointer MouseEvents into
  // the field, focus, the Meta/v key chord, the whole value through the native setter, a paste ClipboardEvent and an
  // "insertFromPaste" input event, change, blur, with short random pauses between (a real bank bounced the old inline
  // shape back to the login step). A page whose controlled inputs compute their state from such events takes the value.
  // No key event carries a character of a value (only the Meta and v keys of the paste chord); the value reaches the
  // page through the native setter and the paste/input events, as any real paste does (docs/THREATS.md 4.2).
  'use strict';
  const CFG = __VAULTD_CFG__;
  let doc = el && el.ownerDocument ? el.ownerDocument : document;
  let win = doc.defaultView;
  // ---- BEGIN shared field rule (identical in arm.js and open.js; docs/PROTOCOL.md §9.6) ----
  // The word lists (CFG.w, js/words.json) are regex sources compiled with flags "iu"; a missing one never matches.
  // Field texts are compared as words: camelCase split, lower case, every run of non-letters/digits one space.
  // A search field (type=search, role=search, inside role=search or a form whose own attributes read as search, or
  // whose name/id/placeholder/aria-label reads as search) is never a login field and never filled.
  // findLogin(pw), among visible, enabled, writable, text-like fields that are not search fields:
  //   1. autocomplete "username", then type=email;
  //   2. with a visible password field pw: the last such field before it in pw's form;
  //   3. without one: a field whose name/id/placeholder/aria-label/label text reads as a login (loginField), or whose
  //      autocomplete names email/tel, or type=tel;
  //   4. without one and none of the above: the only such field of a form with a visible submit control; else none.
  const RX = {};
  ['triggerText', 'triggerAttr', 'stop', 'loginField', 'searchField'].forEach((k) => {
    const src = CFG.w && typeof CFG.w[k] === 'string' ? CFG.w[k] : '(?!)';
    RX[k] = new RegExp(src, 'iu');
  });
  const getA = (e, n) => win.Element.prototype.getAttribute.call(e, n);
  const qsa = (e, s) => Array.from(win.Element.prototype.querySelectorAll.call(e, s));
  const words = (s) => String(s || '').replace(/([\p{Ll}\p{N}])(\p{Lu})/gu, '$1 $2').toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
  const reads = (rx, list) => list.some((s) => s !== '' && rx.test(s));
  // Shown on the page (a control that is disabled for now counts: the fill waits for it). An ancestor below the body
  // whose overflow is not visible and whose box has no width or height clips it to nothing (a step not opened yet).
  const shown = (f) => {
    if (!f) return false;
    const st = win.getComputedStyle(f);
    if (st.visibility === 'hidden' || st.display === 'none') return false;
    if (f.getClientRects().length === 0) return false;
    for (let a = f.parentElement; a && a !== doc.body; a = a.parentElement) {
      const s = win.getComputedStyle(a);
      if (s.overflowX === 'visible' && s.overflowY === 'visible') continue;
      const r = a.getBoundingClientRect();
      if (r.width < 1 || r.height < 1) return false;
    }
    return true;
  };
  const visible = (f) => !!f && !f.disabled && !f.readOnly && shown(f);
  const textLike = (f) => {
    const t = (getA(f, 'type') || 'text').toLowerCase();
    return t === 'text' || t === 'email' || t === 'tel' || t === '';
  };
  const ownWords = (f) => ['name', 'id', 'placeholder', 'aria-label'].map((n) => words(getA(f, n)));
  const formWords = (form) => {
    const out = ['id', 'class', 'name', 'role', 'action'].map((n) => words(getA(form, n)));
    (win.Element.prototype.getAttributeNames.call(form) || []).forEach((n) => {
      if (n.startsWith('data-')) out.push(words(getA(form, n)));
    });
    return out;
  };
  const isSearch = (f) => {
    if ((getA(f, 'type') || '').toLowerCase() === 'search') return true;
    if ((getA(f, 'role') || '').toLowerCase() === 'search' || f.closest('[role="search"]')) return true;
    if (f.form && reads(RX.searchField, formWords(f.form))) return true;
    return reads(RX.searchField, ownWords(f));
  };
  const labelWords = (f) => {
    const out = ownWords(f);
    Array.from(f.labels || []).forEach((l) => out.push(words(l.textContent)));
    (getA(f, 'aria-labelledby') || '').split(/\s+/).forEach((id) => {
      const l = id ? doc.getElementById(id) : null;
      if (l) out.push(words(l.textContent));
    });
    return out;
  };
  const tokens = (f) => (getA(f, 'autocomplete') || '').toLowerCase().split(/\s+/);
  const hasSubmit = (form) => qsa(form,
    'button[type="submit"], input[type="submit"], input[type="image"], button:not([type])').some(shown);
  const findPassword = () =>
    Array.from(doc.querySelectorAll('input[type="password"]')).find(visible) || null;
  const findLogin = (pw) => {
    const all = Array.from(doc.querySelectorAll('input')).filter((f) => visible(f) && textLike(f) && !isSearch(f));
    const byAuto = all.find((f) => tokens(f).includes('username'));
    if (byAuto) return byAuto;
    const byType = all.find((f) => (getA(f, 'type') || '').toLowerCase() === 'email');
    if (byType) return byType;
    if (pw) {
      const before = all.filter((f) => f.form === pw.form &&
        (f.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING));
      return before.length ? before[before.length - 1] : null;
    }
    const byWords = all.find((f) => (getA(f, 'type') || '').toLowerCase() === 'tel' ||
      tokens(f).some((t) => t === 'email' || t.startsWith('tel')) || reads(RX.loginField, labelWords(f)));
    if (byWords) return byWords;
    const sole = all.filter((f) => f.form && all.filter((g) => g.form === f.form).length === 1 && hasSubmit(f.form));
    return sole.length === 1 ? sole[0] : null;
  };
  // The form document: the top one when the rule finds a field there, else the first same-origin frame in tree order
  // (depth <= 3; an unreadable frame and the frames inside it skipped) where it finds one, else the top one. The rule
  // reads doc and win: this points them at the form document and its window.
  const toFormDoc = (root) => {
    const seek = (w, depth) => {
      let d = null;
      try { d = w.document; } catch (e) { d = null; }
      if (!d) return false; // another origin: neither it nor the frames inside it are searched
      doc = d;
      win = w;
      if (findPassword() || findLogin(null)) return true;
      for (let i = 0; depth < 3 && i < w.frames.length; i++) if (seek(w.frames[i], depth + 1)) return true;
      return false;
    };
    if (!seek(root, 0)) {
      doc = root.document;
      win = root;
    }
  };
  // ---- END shared field rule ----
  if (!el) toFormDoc(window);
  const A = win.Reflect.apply;
  const gopd = win.Object.getOwnPropertyDescriptor;
  // Native code reads "function name() { [native code] }", as the given Function.prototype.toString (judge) prints it.
  // Compared character by character (whitespace aside), so that no page builtin (a RegExp or String method) decides it.
  const HEAD = 'function';
  const TAIL = '(){[nativecode]}';
  const nativeBy = (judge, f) => {
    try {
      if (typeof f !== 'function') return false;
      const s = A(judge, f, []);
      if (typeof s !== 'string') return false;
      let t = '';
      for (let i = 0; i < s.length; i++) {
        const ch = s[i];
        if (ch !== ' ' && ch !== '\n' && ch !== '\t' && ch !== '\r') t += ch;
      }
      if (t.length < HEAD.length + TAIL.length) return false;
      for (let i = 0; i < HEAD.length; i++) if (t[i] !== HEAD[i]) return false;
      const end = t.length - TAIL.length;
      for (let i = 0; i < TAIL.length; i++) if (t[end + i] !== TAIL[i]) return false;
      for (let i = HEAD.length; i < end; i++) if (t[i] === '(') return false;
      return true;
    } catch (e) {
      return false;
    }
  };
  // The pristine realm (docs/THREATS.md "Page builtins"): a hidden about:blank frame made here, in this task, so that
  // no page script runs between its creation and the reads below. Its Function.prototype.toString judges every builtin:
  // the page's own one may be a wrapper that prints other wrappers as native code (an error-monitoring SDK does).
  // The frame counts only when it is a real, fresh child of win: the creating builtins of the page are native by its
  // judge, it is win's indexed child (an index of a WindowProxy cannot be redefined by a script), its frameElement is
  // the element made here, its document an empty about:blank, its realm not win's. Else (realm null) the check runs
  // as before, judged by the page's toString. The frame carries the attribute <mark>-p; clear.js removes it.
  const PRISTINE = CFG.m + '-p';
  const realm = (() => {
    let frame = null;
    try {
      const make = win.Document.prototype.createElement;
      const add = win.Node.prototype.appendChild;
      const mark = win.Element.prototype.setAttribute;
      const cw = (A(gopd, null, [win.HTMLIFrameElement.prototype, 'contentWindow']) || {}).get;
      frame = A(make, doc, ['iframe']);
      A(mark, frame, [PRISTINE, '']);
      A(mark, frame, ['aria-hidden', 'true']);
      A(mark, frame, ['hidden', '']);
      frame.style.cssText = 'display:none !important'; // CSSOM: a CSP without unsafe-inline blocks only the attribute
      A(add, doc.documentElement, [frame]);
      const iw = A(cw, frame, []);
      const T = iw.Function.prototype.toString;
      let child = false;
      for (let i = 0; i < 1000 && !child; i++) {
        const w = win[i];
        if (w === undefined) break;
        child = w === iw;
      }
      const d = iw.document;
      const fresh = child && iw !== win && iw.Function !== win.Function && iw.parent === win &&
        iw.frameElement === frame && iw.location.href === 'about:blank' && !!d.body && d.body.firstChild === null &&
        iw.frames.length === 0;
      if (fresh && nativeBy(T, T) && nativeBy(T, A) && nativeBy(T, gopd) && nativeBy(T, make) && nativeBy(T, add) &&
        nativeBy(T, mark) && nativeBy(T, cw)) return { iw, T, frame };
    } catch (e) { /* no pristine realm: the check below runs as before */ }
    try { if (frame) frame.remove(); } catch (e) { /* ignore */ }
    return null;
  })();
  const fnText = realm ? realm.T : win.Function.prototype.toString;
  const native = (f) => nativeBy(fnText, f);
  const desc = (proto, name) => A(gopd, null, [proto, name]) || {};
  const subtle = win.crypto && win.crypto.subtle;
  // The builtins of window w. A table without a prototype: nothing a page adds to Object.prototype shows in it, and
  // it is never handed to page code.
  const take = (w) => ({
    __proto__: null,
    apply: w.Reflect.apply,
    gopd: w.Object.getOwnPropertyDescriptor,
    proto: w.Object.getPrototypeOf,
    hasOwn: w.Object.prototype.hasOwnProperty,
    importKey: w.crypto && w.crypto.subtle && w.crypto.subtle.importKey,
    decrypt: w.crypto && w.crypto.subtle && w.crypto.subtle.decrypt,
    parse: w.JSON.parse,
    TextDecoder: w.TextDecoder,
    decode: w.TextDecoder.prototype.decode,
    atob: w.atob,
    charCodeAt: w.String.prototype.charCodeAt,
    Uint8Array: w.Uint8Array,
    URL: w.URL,
    urlOrigin: desc(w.URL.prototype, 'origin').get,
    Event: w.Event,
    KeyboardEvent: w.KeyboardEvent,
    InputEvent: w.InputEvent,
    FocusEvent: w.FocusEvent,
    MouseEvent: w.MouseEvent,
    ClipboardEvent: w.ClipboardEvent, // optional: a paste imitation, guarded at use (an old browser lacks it)
    DataTransfer: w.DataTransfer, // optional, as ClipboardEvent
    target: desc(w.Event.prototype, 'target').get,
    prevented: desc(w.Event.prototype, 'defaultPrevented').get,
    preventDefault: w.Event.prototype.preventDefault,
    submitter: w.SubmitEvent ? desc(w.SubmitEvent.prototype, 'submitter').get : undefined,
    Promise: w.Promise,
    then: desc(w.Promise.prototype, 'then').value,
    setTimeout: w.setTimeout,
    dispatch: w.EventTarget.prototype.dispatchEvent,
    listen: w.EventTarget.prototype.addEventListener,
    unlisten: w.EventTarget.prototype.removeEventListener,
    setValue: desc(w.HTMLInputElement.prototype, 'value').set,
    getValue: desc(w.HTMLInputElement.prototype, 'value').get,
    setAttr: w.Element.prototype.setAttribute,
    hasAttr: w.Element.prototype.hasAttribute,
    removeAttr: w.Element.prototype.removeAttribute,
    attrNames: w.Element.prototype.getAttributeNames,
    Button: w.HTMLButtonElement,
    formAction: desc(w.HTMLFormElement.prototype, 'action').get,
    formMethod: desc(w.HTMLFormElement.prototype, 'method').get,
    btnForm: desc(w.HTMLButtonElement.prototype, 'form').get,
    btnAction: desc(w.HTMLButtonElement.prototype, 'formAction').get,
    btnMethod: desc(w.HTMLButtonElement.prototype, 'formMethod').get,
    inpForm: desc(w.HTMLInputElement.prototype, 'form').get,
    inpAction: desc(w.HTMLInputElement.prototype, 'formAction').get,
    inpMethod: desc(w.HTMLInputElement.prototype, 'formMethod').get,
    checkValidity: w.HTMLFormElement.prototype.checkValidity,
    requestSubmit: w.HTMLFormElement.prototype.requestSubmit,
    click: w.HTMLElement.prototype.click,
    focus: w.HTMLElement.prototype.focus,
    blur: w.HTMLElement.prototype.blur,
    getRect: w.HTMLElement.prototype.getBoundingClientRect,
    getRandomValues: w.crypto && w.crypto.getRandomValues, // optional: random pauses, fixed fallback when absent
  });
  const B = take(win);
  const P = realm ? take(realm.iw) : null;
  // The value path: builtins that receive the key, the drop file's bytes or text, a value, or that the awaits and the
  // checks rest on (Button: an instanceof test, only the page's own constructor answers it). They are always the
  // page's, and the fill is refused when one of them is not native. Every other one (listeners, timers, the events
  // that carry no value, clicks, attributes, form getters, URL) that is not native, or whose text differs from its
  // pristine counterpart's (a bound or another native function), is taken from the pristine realm instead.
  const VALUE = { __proto__: null, apply: 1, gopd: 1, proto: 1, hasOwn: 1, importKey: 1, decrypt: 1, parse: 1,
    TextDecoder: 1, decode: 1, atob: 1, charCodeAt: 1, Uint8Array: 1, InputEvent: 1, Promise: 1, then: 1, dispatch: 1,
    setValue: 1, getValue: 1, Button: 1 };
  const same = (a, b) => {
    try { return A(fnText, a, []) === A(fnText, b, []); } catch (e) { return false; }
  };
  let pristineUsed = false;
  // An await reads the awaited promise's "constructor" (and, for a promise of another realm, calls its "then"): both
  // must be the natives, as data properties, in the realm of this function and in the page's (a frame may differ).
  const dataIs = (o, name, v) => {
    const d = A(gopd, null, [o, name]);
    return !!d && d.get === undefined && d.set === undefined && d.value === v;
  };
  const IP = A(B.proto, null, [(async () => {})()]);
  const codeCtor = desc(IP, 'constructor').value;
  const codeThen = desc(IP, 'then').value;
  const promisesIntact = () => dataIs(B.Promise.prototype, 'constructor', B.Promise) &&
    dataIs(B.Promise.prototype, 'then', B.then) && dataIs(IP, 'constructor', codeCtor) && dataIs(IP, 'then', codeThen);
  let intact = native(fnText) && native(codeCtor) && native(codeThen) && !!codeCtor && codeCtor.prototype === IP &&
    promisesIntact();
  for (const k in B) {
    if ((k === 'requestSubmit' || k === 'submitter') && !B[k]) continue; // older browsers: optional
    // Optional/guarded at use: a missing or non-native one is not "tampered" (the paste event is skipped, or a fixed
    // pause is used), so a value never flows through a replacement of them.
    if (k === 'ClipboardEvent' || k === 'DataTransfer' || k === 'getRandomValues') continue;
    if (native(B[k]) && (!P || VALUE[k] === 1 || same(B[k], P[k]))) continue;
    if (P && VALUE[k] !== 1 && native(P[k])) {
      B[k] = P[k];
      pristineUsed = true;
      continue;
    }
    intact = false;
  }
  // URL and its origin getter go together: an object of one realm, the getter of the same.
  if (P && (B.URL === P.URL) !== (B.urlOrigin === P.urlOrigin)) {
    B.URL = P.URL;
    B.urlOrigin = P.urlOrigin;
    if (!native(B.URL) || !native(B.urlOrigin)) intact = false;
  }
  // A pristine timer runs on its own window (the frame stays until clear.js removes it); when nothing was taken from
  // the frame, it goes at once and the page is as before.
  const timerWin = P && B.setTimeout === P.setTimeout ? realm.iw : win;
  const dropRealm = () => {
    try { if (realm) realm.frame.remove(); } catch (e) { /* ignore */ }
  };
  if (realm && !pristineUsed) dropRealm();
  const listed = (o) => {
    for (let i = 0; i < CFG.o.length; i++) if (CFG.o[i] === o) return true;
    return false;
  };
  const allowed = () => {
    try {
      return listed(win.location.origin) && listed(win.top.location.origin);
    } catch (e) {
      return false; // the top page is cross-origin: unreadable, refuse
    }
  };
  const put = (state, extra) => {
    const v = Object.assign({ s: state }, extra || {});
    try { win.top[CFG.s] = v; } catch (e) { /* ignore */ }
    try { win.top.sessionStorage.setItem(CFG.s, JSON.stringify(v)); } catch (e) { /* ignore */ }
  };
  // Right before it submits: the address of the top page, as a property of the top window named by the mark. The
  // probe reports "mv" when it is missing (a new document) or differs (a navigation, an SPA route change).
  const stamp = () => {
    try { win.top[CFG.m] = win.top.location.href; } catch (e) { /* ignore */ }
  };
  const wait = (ms) => new B.Promise((res) => { A(B.setTimeout, timerWin, [res, ms]); });
  // A random integer in [lo, hi] from the page's crypto.getRandomValues (never Math.random). When it is not native or
  // not available, a fixed mid value, so a fill never blocks on a missing or replaced builtin.
  const rnd = (lo, hi) => {
    try {
      if (native(B.getRandomValues)) {
        const a = new B.Uint8Array(1);
        A(B.getRandomValues, win.crypto, [a]);
        return lo + (a[0] % (hi - lo + 1));
      }
    } catch (e) { /* ignore */ }
    return (lo + hi) >> 1;
  };
  const getV = (f) => A(B.getValue, f, []);
  const setV = (f, v) => A(B.setValue, f, [v]);
  const attr = (f, name) => A(B.hasAttr, f, [name]);
  const enabled = (b) => !b.disabled && (b.getAttribute('aria-disabled') || '').toLowerCase() !== 'true';
  const isPassword = (f) => (f.getAttribute('type') || '').toLowerCase() === 'password';
  // A control that belongs to a filled field rather than to the form, so that clicking it sends nothing (a
  // show-password or clear button): inside the field's own wrapper (its parent element, when that is not the form or
  // the body and holds no other shown input) or inside a label holding the field, a toggle (aria-pressed), or one whose
  // aria-controls names the field.
  const adornment = (b, fields) => {
    if (b.hasAttribute('aria-pressed')) return true;
    const controls = (b.getAttribute('aria-controls') || '').split(/\s+/);
    return fields.some((f) => {
      if (f.id && controls.includes(f.id)) return true;
      const label = f.closest('label');
      if (label && label.contains(b)) return true;
      const w = f.parentElement;
      if (!w || w === f.form || w.tagName === 'FORM' || w === doc.body || !w.contains(b)) return false;
      return !Array.from(w.querySelectorAll('input')).some((i) =>
        i !== f && (i.getAttribute('type') || '').toLowerCase() !== 'hidden' && shown(i));
    });
  };
  // The control a person would press to send field f (the filled fields are given), by preference an enabled one:
  //   1. in f's form, a shown submit control (one that is not a field's adornment preferred);
  //   2. a form without one: its only shown button (type=button, role=button) that is not a field's adornment (a
  //      reset button does not count);
  //   3. a form with neither: no control (the form is sent with requestSubmit);
  //   4. no form: within the nearest 5 ancestors, the nearest shown submit control; else the nearest ancestor with
  //      exactly one shown button; adornments never count.
  // In 2 and 4's second search, a button whose own label (text, aria-label) reads as a stop word (sign up, passkey...)
  // never counts.
  const pick = (list) => list.find((b) => shown(b) && enabled(b)) || list.find(shown) || null;
  const submitter = (f, fields) => {
    const ok = (b) => !adornment(b, fields);
    const go = (b) => ok(b) && !reads(RX.stop, [words(b.textContent), words(b.getAttribute('aria-label'))]);
    if (f.form) {
      const subs = Array.from(f.form.querySelectorAll(
        'button[type="submit"], input[type="submit"], input[type="image"], button:not([type])'));
      const b = pick(subs.filter(ok)) || pick(subs);
      if (b) return { form: f.form, button: b, kind: 1 };
      const btns = Array.from(f.form.querySelectorAll(
        'button:not([type="reset"]), input[type="button"], [role="button"]')).filter((x) => shown(x) && go(x));
      if (btns.length === 1) return { form: f.form, button: btns[0], kind: 2 };
      return { form: f.form, button: null, kind: 3 };
    }
    let n = f.parentElement;
    for (let i = 0; n && i < 5; i++, n = n.parentElement) {
      const sub = pick(Array.from(n.querySelectorAll('button[type="submit"], input[type="submit"]')).filter(ok));
      if (sub) return { form: null, button: sub, kind: 4 };
    }
    n = f.parentElement;
    for (let i = 0; n && i < 5; i++, n = n.parentElement) {
      const btns = Array.from(n.querySelectorAll('button')).filter((b) => shown(b) && go(b));
      if (btns.length === 1) return { form: null, button: btns[0], kind: 4 };
      if (btns.length > 1) break;
    }
    return { form: null, button: null, kind: 0 };
  };
  // Where a form submission goes: the submitter's formaction/formmethod when it sets them, else the form's. Read
  // through the prototypes' getters, so that a field named "action" or "method" cannot stand in for them.
  const destination = (form, btn) => {
    let action = A(B.formAction, form, []);
    let method = A(B.formMethod, form, []);
    if (btn) {
      const isBtn = btn instanceof B.Button;
      if (A(isBtn ? B.btnForm : B.inpForm, btn, []) === form) {
        if (attr(btn, 'formaction')) action = A(isBtn ? B.btnAction : B.inpAction, btn, []);
        if (attr(btn, 'formmethod')) method = A(isBtn ? B.btnMethod : B.inpMethod, btn, []);
      }
    }
    let o = 'null';
    try { o = A(B.urlOrigin, new B.URL(action, doc.baseURI), []); } catch (e) { o = 'null'; }
    return { ok: listed(o), get: method !== 'post' }; // the getters give the method in lower case
  };
  // Paseo's snapshot names an input without an aria-label, label, title or placeholder by its value: give every
  // field vaultd fills an aria-label first, so that no snapshot can show what was filled. The mark lets vaultd's
  // clear function find every field it filled (and the copies a page makes with cloneNode) after the fill.
  const named = (f, label) => {
    if (!(f.getAttribute('aria-label') || '').trim()) A(B.setAttr, f, ['aria-label', label]);
    A(B.setAttr, f, [CFG.m, '']);
  };
  const fire = (f, e) => A(B.dispatch, f, [e]);
  // Pointer events on a control, at the centre of its box: a real mouse press. clientX/clientY from the rect, rounded.
  const mouse = (f, types) => {
    const r = A(B.getRect, f, []);
    const x = Math.round(r.left + r.width / 2);
    const y = Math.round(r.top + r.height / 2);
    for (let i = 0; i < types.length; i++) {
      fire(f, new B.MouseEvent(types[i], { bubbles: true, cancelable: true, button: 0, view: win, clientX: x, clientY: y }));
    }
  };
  // Imitates a Cmd+V paste into f: a pointer into the field, the Meta/v key chord (no character of the value), the
  // whole value through the native setter, a paste ClipboardEvent + insertFromPaste input, change, blur. The value
  // reaches the page through the setter and the paste/input events, as any real paste does (never through a key event).
  const fill = async (f, v) => {
    mouse(f, ['mousedown', 'mouseup', 'click']);
    A(B.focus, f, []);
    const synthetic = doc.activeElement !== f; // a background document: focus() did not move the focus
    if (synthetic) {
      fire(f, new B.FocusEvent('focus'));
      fire(f, new B.FocusEvent('focusin', { bubbles: true }));
    }
    await wait(rnd(40, 120));
    fire(f, new B.KeyboardEvent('keydown', { key: 'Meta', code: 'MetaLeft', keyCode: 91, metaKey: true, bubbles: true, cancelable: true }));
    await wait(rnd(20, 60));
    fire(f, new B.KeyboardEvent('keydown', { key: 'v', code: 'KeyV', keyCode: 86, metaKey: true, bubbles: true, cancelable: true }));
    setV(f, v);
    if (native(B.ClipboardEvent) && native(B.DataTransfer)) {
      const dt = new B.DataTransfer();
      dt.setData('text/plain', v);
      fire(f, new B.ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: dt }));
    }
    fire(f, new B.InputEvent('beforeinput', { bubbles: true, cancelable: true, inputType: 'insertFromPaste', data: v }));
    fire(f, new B.InputEvent('input', { bubbles: true, inputType: 'insertFromPaste', data: v }));
    if (getV(f) !== v) setV(f, v);
    await wait(rnd(20, 60));
    fire(f, new B.KeyboardEvent('keyup', { key: 'v', code: 'KeyV', keyCode: 86, bubbles: true }));
    fire(f, new B.KeyboardEvent('keyup', { key: 'Meta', code: 'MetaLeft', keyCode: 91, bubbles: true }));
    fire(f, new B.Event('change', { bubbles: true }));
    A(B.blur, f, []);
    if (synthetic) {
      fire(f, new B.FocusEvent('blur'));
      fire(f, new B.FocusEvent('focusout', { bubbles: true }));
    }
  };
  // Removes the copies a page keeps in attributes: the value attribute (React mirrors a controlled input's value
  // there) and every data-* attribute but the mark (input-mask helpers keep the previous value there).
  const strip = (f) => {
    A(B.attrNames, f, []).forEach((n) => {
      if (n === 'value' || (n.startsWith('data-') && n !== CFG.m)) A(B.removeAttr, f, [n]);
    });
  };
  // Empties a field (the page hears it: input, change); when the page puts a value back (a framework restoring its
  // state), empties it once more without events. Then strips the copies, also when the field was already empty.
  const empty = (f) => {
    if (getV(f) !== '') {
      setV(f, '');
      fire(f, new B.Event('input', { bubbles: true }));
      fire(f, new B.Event('change', { bubbles: true }));
      if (getV(f) !== '') setV(f, '');
    }
    strip(f);
  };
  // Base64 to bytes with the natives taken above only.
  const b64 = (s) => {
    const bin = A(B.atob, win, [s]);
    const out = new B.Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = A(B.charCodeAt, bin, [i]);
    return out;
  };
  // A value of the drop file: an own, non-empty string, else null (never read through the prototype chain).
  const field = (c, name) => (A(B.hasOwn, c, [name]) && typeof c[name] === 'string' && c[name] !== '' ? c[name] : null);

  if (!allowed()) { dropRealm(); put('wrong_site'); return 'wrong_site'; }
  if (!intact) { dropRealm(); put('error', { d: 'page_builtins' }); return 'tampered'; }
  // A sign-up or password-change form is never filled (v1.1.8): a visible password field for a new password
  // (autocomplete "new-password") whose form (without one, the document) also shows a name field (autocomplete
  // given-name, family-name, name) or another password field. "new-password" alone does not count: some login forms
  // carry it to keep the browser's autofill away. An unknown login sent in round 1 can bring such a form up.
  const signup = () => Array.from(doc.querySelectorAll('input[type="password"]')).filter(visible).some((p) => {
    if (!tokens(p).includes('new-password')) return false;
    const near = (p.form ? qsa(p.form, 'input') : Array.from(doc.querySelectorAll('input'))).filter((f) => f !== p && visible(f));
    return near.some((f) => (getA(f, 'type') || '').toLowerCase() === 'password' ||
      tokens(f).some((t) => t === 'given-name' || t === 'family-name' || t === 'name'));
  });
  if (signup()) { dropRealm(); return 'signup'; }
  const pw0 = findPassword();
  const login0 = findLogin(pw0);
  if (!pw0 && !login0) { dropRealm(); return 'no_fields'; }
  const pwRound = !!pw0;

  const topDoc = win.top.document; // readable: allowed() required a same-origin top
  const inp = topDoc.createElement('input');
  inp.type = 'file';
  A(B.setAttr, inp, ['aria-label', CFG.l]);
  inp.tabIndex = -1;
  // Off-screen but with a box and no opacity 0: Paseo's snapshot gives refs only to such elements.
  inp.style.cssText = 'position:fixed;left:-10000px;top:0;width:2px;height:2px;';
  // First in the body: Paseo's snapshot is cut after ~1500 nodes, so an element at the end of a long page gets no ref.
  const host = topDoc.body || topDoc.documentElement;
  host.insertBefore(inp, host.firstChild);
  A(B.listen, inp, ['change', async () => {
    const file = inp.files && inp.files[0];
    inp.remove();
    if (!file) { put('error'); return; }
    let raw;
    try { raw = A(B.parse, win.JSON, [await file.text()]); } catch (e) { put('error'); return; }
    put('received');
    const set = [];
    // What was filled and every marked field (copies a page made with cloneNode carry the mark). References to the
    // fields are kept for that, never the values.
    const touched = () => new Set([...set, ...doc.querySelectorAll('[' + CFG.m + ']')]);
    const wipe = () => touched().forEach((f) => { try { empty(f); } catch (e2) { /* ignore */ } });
    try {
      if (!allowed()) { put('wrong_site'); return; }
      // The key and the plain text pass only through awaits whose promise lookups are still the natives.
      if (!promisesIntact()) { put('error', { d: 'page_builtins' }); return; }
      const key = await A(B.importKey, subtle, ['raw', b64(CFG.k), 'AES-GCM', false, ['decrypt']]);
      if (!promisesIntact()) { put('error', { d: 'page_builtins' }); return; }
      const pt = await A(B.decrypt, subtle, [{ name: 'AES-GCM', iv: b64(raw.iv) }, key, b64(raw.ct)]);
      raw = null;
      const dec = new B.TextDecoder();
      let c = A(B.parse, win.JSON, [A(B.decode, dec, [pt])]);
      if (!allowed()) { c = null; put('wrong_site'); return; }
      const u = field(c, 'u');
      const pv = pwRound ? field(c, 'p') : null;
      c = null;
      if (pwRound && pv === null) { put('error'); return; } // a password round's drop file always has one
      if (signup()) { put('no_submit', { d: 'signup' }); return; } // the page turned into a sign-up form meanwhile
      const pwSeen = findPassword();
      const pw = pwRound ? pwSeen : null; // a login-only round leaves a password field that appeared alone
      if (pwRound && !pw) { put('no_fields'); return; }
      const login = findLogin(pwSeen);
      let l = false;
      let p = false;
      if (login && u !== null && (CFG.r === 1 || !getV(login))) {
        named(login, 'Login');
        await fill(login, A(B.decode, dec, [b64(u)]));
        set.push(login);
        l = true;
      }
      if (pw) {
        named(pw, 'Password');
        await fill(pw, A(B.decode, dec, [b64(pv)]));
        set.push(pw);
        p = true;
      }
      if (!l && !p) { put('no_fields'); return; }
      // A classic login leaves this document for the site's next page, and the browser may keep it in its
      // back-forward cache with the values in the fields: an agent going back in the tab vaultd hands over would find
      // them. When the document is hidden (the form's data went out with the submission before that), empty what was
      // filled.
      const filled = set.slice();
      A(B.listen, win, ['pagehide', () => {
        new Set([...filled, ...doc.querySelectorAll('[' + CFG.m + ']')]).forEach((f) => {
          try { empty(f); } catch (e2) { /* ignore */ }
        });
        filled.length = 0;
      }, { once: true }]);
      // The page re-renders: a field it did not take is empty again (a value it reformatted counts), or gone.
      const took = () => set.every((f) => f.isConnected && getV(f) !== '');
      await wait(rnd(600, 900)); // the gap the real login had before "Dalej", randomised (never fixed)
      if (!took()) { wipe(); put('not_accepted', { d: 'value_reset', l, p }); return; }
      const target = pw || login;
      let sub = submitter(target, set);
      if (sub.button) {
        // A control that is replaced meanwhile (a re-render) is found again.
        for (let i = 0; i < 20; i++) {
          if (!sub.button.isConnected) sub = submitter(target, set);
          if (!sub.button || enabled(sub.button)) break;
          await wait(100);
        }
        if (sub.button && !sub.button.isConnected) sub = submitter(target, set);
        if (sub.button && !enabled(sub.button)) { wipe(); put('not_accepted', { d: 'button_disabled', l, p }); return; }
        if (!took()) { wipe(); put('not_accepted', { d: 'value_reset', l, p }); return; }
      }
      if (!allowed()) { wipe(); put('wrong_site', { l, p }); return; }
      let natively = false; // a native POST to an allowed origin went through: the browser built its entry list
      if (sub.form) {
        if (sub.kind === 3 && !B.requestSubmit) { wipe(); put('no_submit', { l, p }); return; }
        const btn = sub.kind === 1 ? sub.button : null;
        const dest = destination(sub.form, btn);
        if (!dest.ok) { wipe(); put('wrong_site', { d: 'form_action', l, p }); return; }
        // The browser would refuse an invalid form (a required field left empty) without sending anything: say so
        // instead of "submitted". Only where the browser validates: a submit control's click and requestSubmit.
        const validates = sub.kind === 3 || (sub.kind === 1 && !attr(sub.button, 'formnovalidate'));
        if (validates && !attr(sub.form, 'novalidate') && !A(B.checkValidity, sub.form, [])) {
          wipe();
          put('not_accepted', { d: 'form_invalid', l, p });
          return;
        }
        // The last word before the browser sends: a listener on the window runs after the page's own submit
        // handlers. A submission the page does not take over itself must still go to an allowed origin, by POST.
        const last = (e) => {
          if (A(B.target, e, []) !== sub.form) return; // another form of the page: keep listening for ours
          A(B.unlisten, win, ['submit', last]);
          if (A(B.prevented, e, [])) return;
          const now = destination(sub.form, (B.submitter ? A(B.submitter, e, []) : null) || btn);
          if (now.ok && !now.get) { natively = true; return; }
          A(B.preventDefault, e, []);
          wipe();
          put(now.ok ? 'no_submit' : 'wrong_site', { d: now.ok ? 'form_method' : 'form_action', l, p });
        };
        A(B.listen, win, ['submit', last]);
        stamp();
        put('submitted', { l, p });
        if (sub.button) { mouse(sub.button, ['mousedown', 'mouseup']); A(B.click, sub.button, []); }
        else A(B.requestSubmit, sub.form, []);
      } else if (sub.button) {
        // No form to check: the page's own script decides where the values go.
        stamp();
        put('submitted', { l, p });
        mouse(sub.button, ['mousedown', 'mouseup']);
        A(B.click, sub.button, []);
      } else {
        wipe();
        put('no_submit', { l, p });
        return;
      }
      // Right after the click. The copies in attributes are never submitted: strip them now. After a native POST the
      // filled fields are no longer needed either (the browser built the entry list during the click).
      touched().forEach((f) => { try { strip(f); } catch (e2) { /* ignore */ } });
      if (natively) wipe();
      // Still in the same task (vaultd cannot read the slot in between), after the microtasks the click queued (a
      // framework's state update): a submission never changes a password field's type, a visibility toggle does.
      await null;
      await null;
      if (p && !natively && !isPassword(pw)) {
        wipe();
        put('not_accepted', { d: 'wrong_control', l, p });
      }
    } catch (e) {
      wipe();
      put('error');
    } finally {
      set.length = 0;
    }
  }, { once: true }]);
  put('armed');
  return pwRound ? 'armed_password' : 'armed';
}
