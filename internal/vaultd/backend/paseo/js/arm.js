(el) => {
  // vaultd's fill function (docs/PROTOCOL.md §9.6 steps 4 and 6). vaultd writes CFG for one round: the allowed
  // origins (o), a one-time AES-256-GCM key (k, base64), the round (r), the name of the result slot (s), the label of
  // the drop input (l) and the attribute that marks every field it fills (m). No login value is in this text: the
  // page reads them from the file vaultd uploads into the drop input, encrypted under k.
  //
  // It runs in the page's main world, in a tab vaultd opened itself (no agent script ever ran in it). The builtins it
  // needs are taken here, before the values exist, and refused when a script of the page replaced them with
  // non-native code; a page script that ran first could still hide a replacement from that check (docs/THREATS.md 4.2).
  //
  // Each field is filled the way a password manager fills a marked autofill (click, focus, key events, the whole value
  // through the native setter, key events, an "insertReplacementText" input event, change, blur), so that a page whose
  // controlled inputs compute their state from such events takes the value. No event carries a character of a value.
  const CFG = __VAULTD_CFG__;
  const doc = el && el.ownerDocument ? el.ownerDocument : document;
  const win = doc.defaultView;
  const fnText = win.Function.prototype.toString;
  const nativeRe = /^function [^(]*\(\) \{\s*\[native code\]\s*\}$/;
  const native = (f) => {
    try {
      return typeof f === 'function' && nativeRe.test(fnText.call(f));
    } catch (e) {
      return false;
    }
  };
  const desc = (proto, name) => win.Object.getOwnPropertyDescriptor(proto, name) || {};
  const subtle = win.crypto && win.crypto.subtle;
  const B = {
    importKey: subtle && subtle.importKey,
    decrypt: subtle && subtle.decrypt,
    parse: win.JSON.parse,
    TextDecoder: win.TextDecoder,
    atob: win.atob,
    URL: win.URL,
    Event: win.Event,
    KeyboardEvent: win.KeyboardEvent,
    InputEvent: win.InputEvent,
    FocusEvent: win.FocusEvent,
    Promise: win.Promise,
    setTimeout: win.setTimeout,
    dispatch: win.EventTarget.prototype.dispatchEvent,
    listen: win.EventTarget.prototype.addEventListener,
    unlisten: win.EventTarget.prototype.removeEventListener,
    setValue: desc(win.HTMLInputElement.prototype, 'value').set,
    getValue: desc(win.HTMLInputElement.prototype, 'value').get,
    setAttr: win.Element.prototype.setAttribute,
    removeAttr: win.Element.prototype.removeAttribute,
    attrNames: win.Element.prototype.getAttributeNames,
    formAction: desc(win.HTMLFormElement.prototype, 'action').get,
    formMethod: desc(win.HTMLFormElement.prototype, 'method').get,
    btnAction: desc(win.HTMLButtonElement.prototype, 'formAction').get,
    btnMethod: desc(win.HTMLButtonElement.prototype, 'formMethod').get,
    inpAction: desc(win.HTMLInputElement.prototype, 'formAction').get,
    inpMethod: desc(win.HTMLInputElement.prototype, 'formMethod').get,
    requestSubmit: win.HTMLFormElement.prototype.requestSubmit,
    click: win.HTMLElement.prototype.click,
    focus: win.HTMLElement.prototype.focus,
    blur: win.HTMLElement.prototype.blur,
  };
  const intact = native(fnText) && Object.keys(B).every((k) => k === 'requestSubmit' ? !B[k] || native(B[k]) : native(B[k]));
  const allowed = () => {
    try {
      return CFG.o.includes(win.location.origin) && CFG.o.includes(win.top.location.origin);
    } catch (e) {
      return false; // the top page is cross-origin: unreadable, refuse
    }
  };
  const put = (state, extra) => {
    const v = Object.assign({ s: state }, extra || {});
    try { win.top[CFG.s] = v; } catch (e) { /* ignore */ }
    try { win.top.sessionStorage.setItem(CFG.s, JSON.stringify(v)); } catch (e) { /* ignore */ }
  };
  const wait = (ms) => new B.Promise((res) => { B.setTimeout.call(win, res, ms); });
  // Shown on the page (a control that is disabled for now counts: the fill waits for it).
  const shown = (f) => {
    if (!f) return false;
    const st = win.getComputedStyle(f);
    if (st.visibility === 'hidden' || st.display === 'none') return false;
    return f.getClientRects().length > 0;
  };
  const visible = (f) => !!f && !f.disabled && !f.readOnly && shown(f);
  const enabled = (b) => !b.disabled && (b.getAttribute('aria-disabled') || '').toLowerCase() !== 'true';
  const textLike = (f) => {
    const t = (f.getAttribute('type') || 'text').toLowerCase();
    return t === 'text' || t === 'email' || t === 'tel' || t === '';
  };
  const findPassword = () =>
    Array.from(doc.querySelectorAll('input[type="password"]')).find(visible) || null;
  const findLogin = (pw) => {
    const all = Array.from(doc.querySelectorAll('input')).filter((f) => visible(f) && textLike(f));
    const byAuto = all.find((f) => (f.getAttribute('autocomplete') || '').split(/\s+/).includes('username'));
    if (byAuto) return byAuto;
    const byType = all.find((f) => (f.getAttribute('type') || '').toLowerCase() === 'email');
    if (byType) return byType;
    if (pw) {
      const before = all.filter((f) => f.form === pw.form &&
        (f.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING));
      return before.length ? before[before.length - 1] : null;
    }
    return all.length ? all[0] : null;
  };
  // The control a person would press to send field f, by preference an enabled one:
  //   1. in f's form, a shown submit control;
  //   2. a form without one: its only shown button (type=button, role=button; a reset button does not count);
  //   3. a form with neither: no control (the form is sent with requestSubmit);
  //   4. no form: the nearest ancestor (5 levels at most) with a shown submit control, or exactly one shown button.
  const pick = (list) => list.find((b) => shown(b) && enabled(b)) || list.find(shown) || null;
  const submitter = (f) => {
    if (f.form) {
      const b = pick(Array.from(f.form.querySelectorAll(
        'button[type="submit"], input[type="submit"], input[type="image"], button:not([type])')));
      if (b) return { form: f.form, button: b, kind: 1 };
      const btns = Array.from(f.form.querySelectorAll(
        'button:not([type="reset"]), input[type="button"], [role="button"]')).filter(shown);
      if (btns.length === 1) return { form: f.form, button: btns[0], kind: 2 };
      return { form: f.form, button: null, kind: 3 };
    }
    let n = f.parentElement;
    for (let i = 0; n && i < 5; i++, n = n.parentElement) {
      const sub = pick(Array.from(n.querySelectorAll('button[type="submit"], input[type="submit"]')));
      if (sub) return { form: null, button: sub, kind: 4 };
      const btns = Array.from(n.querySelectorAll('button')).filter(shown);
      if (btns.length === 1) return { form: null, button: btns[0], kind: 4 };
      if (btns.length > 1) break;
    }
    return { form: null, button: null, kind: 0 };
  };
  // Where a form submission goes: the submitter's formaction/formmethod when it sets them, else the form's. Read
  // through the prototypes' getters, so that a field named "action" or "method" cannot stand in for them.
  const destination = (form, btn) => {
    let action = B.formAction.call(form);
    let method = B.formMethod.call(form);
    if (btn && btn.form === form && btn.hasAttribute('formaction')) {
      action = (btn.tagName === 'BUTTON' ? B.btnAction : B.inpAction).call(btn);
    }
    if (btn && btn.form === form && btn.hasAttribute('formmethod')) {
      method = (btn.tagName === 'BUTTON' ? B.btnMethod : B.inpMethod).call(btn);
    }
    let o = 'null';
    try { o = new B.URL(action, doc.baseURI).origin; } catch (e) { o = 'null'; }
    return { ok: CFG.o.includes(o), get: String(method).toLowerCase() !== 'post' };
  };
  // Paseo's snapshot names an input without an aria-label, label, title or placeholder by its value: give every
  // field vaultd fills an aria-label first, so that no snapshot can show what was filled. The mark lets vaultd's
  // clear function find every field it filled (and the copies a page makes with cloneNode) after the fill.
  const named = (f, label) => {
    if (!(f.getAttribute('aria-label') || '').trim()) B.setAttr.call(f, 'aria-label', label);
    B.setAttr.call(f, CFG.m, '');
  };
  const fire = (f, e) => B.dispatch.call(f, e);
  // Key events without key, code, keyCode or charCode: they tell the page "a key was used", never which.
  const keys = (f) => ['keydown', 'keypress', 'keyup'].forEach((t) =>
    fire(f, new B.KeyboardEvent(t, { bubbles: true, cancelable: true })));
  const fill = (f, v) => {
    B.click.call(f);
    B.focus.call(f);
    const synthetic = doc.activeElement !== f; // a background document: focus() did not move the focus
    if (synthetic) {
      fire(f, new B.FocusEvent('focus'));
      fire(f, new B.FocusEvent('focusin', { bubbles: true }));
    }
    keys(f);
    B.setValue.call(f, v);
    keys(f);
    if (B.getValue.call(f) !== v) B.setValue.call(f, v);
    fire(f, new B.InputEvent('input', { bubbles: true, inputType: 'insertReplacementText' }));
    fire(f, new B.Event('change', { bubbles: true }));
    B.blur.call(f);
    if (synthetic) {
      fire(f, new B.FocusEvent('blur'));
      fire(f, new B.FocusEvent('focusout', { bubbles: true }));
    }
  };
  // Empties a field (the page hears it: input, change); when the page puts a value back (a framework restoring its
  // state), empties it once more without events. Then removes the copies a page keeps in attributes: the value
  // attribute (React mirrors a controlled input's value there) and every data-* attribute but the mark (input-mask
  // helpers keep the previous value there), also when the field was already empty.
  const empty = (f) => {
    if (B.getValue.call(f) !== '') {
      B.setValue.call(f, '');
      fire(f, new B.Event('input', { bubbles: true }));
      fire(f, new B.Event('change', { bubbles: true }));
      if (B.getValue.call(f) !== '') B.setValue.call(f, '');
    }
    B.attrNames.call(f).forEach((n) => {
      if (n === 'value' || (n.startsWith('data-') && n !== CFG.m)) B.removeAttr.call(f, n);
    });
  };
  const b64 = (s) => Uint8Array.from(B.atob.call(win, s), (c) => c.charCodeAt(0));

  if (!allowed()) { put('wrong_site'); return 'wrong_site'; }
  if (!intact) { put('error', { d: 'page_builtins' }); return 'tampered'; }
  const pw0 = findPassword();
  const login0 = findLogin(pw0);
  if (!pw0 && !login0) return 'no_fields';

  const inp = doc.createElement('input');
  inp.type = 'file';
  B.setAttr.call(inp, 'aria-label', CFG.l);
  inp.tabIndex = -1;
  // Off-screen but with a box and no opacity 0: Paseo's snapshot gives refs only to such elements.
  inp.style.cssText = 'position:fixed;left:-10000px;top:0;width:2px;height:2px;';
  (doc.body || doc.documentElement).appendChild(inp);
  B.listen.call(inp, 'change', async () => {
    const file = inp.files && inp.files[0];
    inp.remove();
    if (!file) { put('error'); return; }
    let raw;
    try { raw = B.parse.call(win.JSON, await file.text()); } catch (e) { put('error'); return; }
    put('received');
    const set = [];
    // What was filled and every marked field (copies a page made with cloneNode carry the mark). References to the
    // fields are kept for that, never the values.
    const touched = () => new Set([...set, ...doc.querySelectorAll('[' + CFG.m + ']')]);
    const wipe = () => touched().forEach((f) => { try { empty(f); } catch (e2) { /* ignore */ } });
    try {
      if (!allowed()) { put('wrong_site'); return; }
      const key = await B.importKey.call(subtle, 'raw', b64(CFG.k), 'AES-GCM', false, ['decrypt']);
      const pt = await B.decrypt.call(subtle, { name: 'AES-GCM', iv: b64(raw.iv) }, key, b64(raw.ct));
      raw = null;
      const dec = new B.TextDecoder();
      let c = B.parse.call(win.JSON, dec.decode(pt));
      if (!allowed()) { c = null; put('wrong_site'); return; }
      const pw = findPassword();
      const login = findLogin(pw);
      let l = false;
      let p = false;
      if (login && c.u && (CFG.r === 1 || !B.getValue.call(login))) {
        named(login, 'Login');
        fill(login, dec.decode(b64(c.u)));
        set.push(login);
        l = true;
      }
      if (pw) {
        named(pw, 'Password');
        fill(pw, dec.decode(b64(c.p)));
        set.push(pw);
        p = true;
      }
      c = null;
      if (!l && !p) { put('no_fields'); return; }
      // A classic login leaves this document for the site's next page, and the browser may keep it in its
      // back-forward cache with the values in the fields: an agent going back in the tab vaultd hands over would find
      // them. When the document is hidden (the form's data went out with the submission before that), empty what was
      // filled.
      const filled = set.slice();
      B.listen.call(win, 'pagehide', () => {
        new Set([...filled, ...doc.querySelectorAll('[' + CFG.m + ']')]).forEach((f) => {
          try { empty(f); } catch (e2) { /* ignore */ }
        });
        filled.length = 0;
      }, { once: true });
      // The page re-renders: a field it did not take is empty again (a value it reformatted counts), or gone.
      const took = () => set.every((f) => f.isConnected && B.getValue.call(f) !== '');
      await wait(150);
      if (!took()) { wipe(); put('not_accepted', { d: 'value_reset', l, p }); return; }
      const sub = submitter(pw || login);
      if (sub.button) {
        for (let i = 0; i < 20 && !enabled(sub.button); i++) await wait(100);
        if (!enabled(sub.button)) { wipe(); put('not_accepted', { d: 'button_disabled', l, p }); return; }
        if (!took()) { wipe(); put('not_accepted', { d: 'value_reset', l, p }); return; }
      }
      if (!allowed()) { wipe(); put('wrong_site', { l, p }); return; }
      if (sub.form) {
        if (sub.kind === 3 && !B.requestSubmit) { wipe(); put('no_submit', { l, p }); return; }
        const btn = sub.kind === 1 ? sub.button : null;
        const dest = destination(sub.form, btn);
        if (!dest.ok) { wipe(); put('wrong_site', { d: 'form_action', l, p }); return; }
        // The last word before the browser sends: a listener on the window runs after the page's own submit
        // handlers. A submission the page does not take over itself must still go to an allowed origin, by POST.
        const last = (e) => {
          if (e.target !== sub.form) return; // another form of the page: keep listening for ours
          B.unlisten.call(win, 'submit', last);
          if (e.defaultPrevented) return;
          const now = destination(sub.form, e.submitter || btn);
          if (now.ok && !now.get) return;
          e.preventDefault();
          wipe();
          put(now.ok ? 'no_submit' : 'wrong_site', { d: now.ok ? 'form_method' : 'form_action', l, p });
        };
        B.listen.call(win, 'submit', last);
        put('submitted', { l, p });
        if (sub.button) B.click.call(sub.button);
        else B.requestSubmit.call(sub.form);
      } else if (sub.button) {
        // No form to check: the page's own script decides where the values go.
        put('submitted', { l, p });
        B.click.call(sub.button);
      } else {
        wipe();
        put('no_submit', { l, p });
      }
    } catch (e) {
      wipe();
      put('error');
    } finally {
      set.length = 0;
    }
  }, { once: true });
  put('armed');
  return 'armed';
}
