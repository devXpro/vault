(el) => {
  // vaultd's fill function (docs/PROTOCOL.md §9.6 steps 4 and 6). vaultd writes CFG for one round: the allowed
  // origins (o), a one-time AES-256-GCM key (k, base64), the round (r), the name of the result slot (s), the label of
  // the drop input (l) and the attribute that marks every field it fills (m). No login value is in this text: the
  // page reads them from the file vaultd uploads into the drop input, encrypted under k.
  //
  // It runs in the page's main world, in a tab vaultd opened itself (no agent script ever ran in it). The builtins it
  // needs are taken here, before the values exist, and refused when a script of the page replaced them with
  // non-native code; a page script that ran first could still hide a replacement from that check (docs/THREATS.md 4.2).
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
    dispatch: win.EventTarget.prototype.dispatchEvent,
    listen: win.EventTarget.prototype.addEventListener,
    setValue: desc(win.HTMLInputElement.prototype, 'value').set,
    getValue: desc(win.HTMLInputElement.prototype, 'value').get,
    setAttr: win.Element.prototype.setAttribute,
    formAction: desc(win.HTMLFormElement.prototype, 'action').get,
    formMethod: desc(win.HTMLFormElement.prototype, 'method').get,
    btnAction: desc(win.HTMLButtonElement.prototype, 'formAction').get,
    btnMethod: desc(win.HTMLButtonElement.prototype, 'formMethod').get,
    inpAction: desc(win.HTMLInputElement.prototype, 'formAction').get,
    inpMethod: desc(win.HTMLInputElement.prototype, 'formMethod').get,
    requestSubmit: win.HTMLFormElement.prototype.requestSubmit,
    click: win.HTMLElement.prototype.click,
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
  const visible = (f) => {
    if (!f || f.disabled || f.readOnly) return false;
    const st = win.getComputedStyle(f);
    if (st.visibility === 'hidden' || st.display === 'none') return false;
    return f.getClientRects().length > 0;
  };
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
  const submitter = (f) => {
    const vis = (b) => visible(b);
    if (f.form) {
      const b = Array.from(f.form.querySelectorAll('button[type="submit"], input[type="submit"], button:not([type])'))
        .find(vis);
      return { form: f.form, button: b || null };
    }
    // No form element: the nearest ancestor (5 levels at most) with a visible submit control, or exactly one
    // visible button.
    let n = f.parentElement;
    for (let i = 0; n && i < 5; i++, n = n.parentElement) {
      const sub = Array.from(n.querySelectorAll('button[type="submit"], input[type="submit"]')).find(vis);
      if (sub) return { form: null, button: sub };
      const btns = Array.from(n.querySelectorAll('button')).filter(vis);
      if (btns.length === 1) return { form: null, button: btns[0] };
      if (btns.length > 1) break;
    }
    return { form: null, button: null };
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
  const setValue = (f, v) => {
    B.setValue.call(f, v);
    B.dispatch.call(f, new B.Event('input', { bubbles: true }));
    B.dispatch.call(f, new B.Event('change', { bubbles: true }));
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
    const wipe = () => set.forEach((f) => { try { setValue(f, ''); } catch (e2) { /* ignore */ } });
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
        setValue(login, dec.decode(b64(c.u)));
        set.push(login);
        l = true;
      }
      if (pw) {
        named(pw, 'Password');
        setValue(pw, dec.decode(b64(c.p)));
        set.push(pw);
        p = true;
      }
      c = null;
      if (!l && !p) { put('no_fields'); return; }
      // A classic login leaves this document for the site's next page, and the browser may keep it in its
      // back-forward cache with the values in the fields: an agent going back in the tab vaultd hands over would find
      // them. When the document is hidden (the form's data went out with the submission before that), empty what was
      // filled. References to the fields are kept for that, never the values.
      const filled = set.slice();
      B.listen.call(win, 'pagehide', () => {
        new Set([...filled, ...doc.querySelectorAll('[' + CFG.m + ']')]).forEach((f) => {
          try { if (B.getValue.call(f) !== '') setValue(f, ''); } catch (e2) { /* ignore */ }
        });
        filled.length = 0;
      }, { once: true });
      const sub = submitter(pw || login);
      if (sub.form && B.requestSubmit) {
        const btn = sub.button && sub.button.form === sub.form ? sub.button : null;
        const dest = destination(sub.form, btn);
        if (!dest.ok) { wipe(); put('wrong_site', { d: 'form_action', l, p }); return; }
        // The last word before the browser sends: a listener on the window runs after the page's own submit
        // handlers. A submission the page does not take over itself must still go to an allowed origin, by POST.
        const last = (e) => {
          if (e.target !== sub.form) return; // another form of the page: keep listening for ours
          win.EventTarget.prototype.removeEventListener.call(win, 'submit', last);
          if (e.defaultPrevented) return;
          const now = destination(sub.form, e.submitter || btn);
          if (now.ok && !now.get) return;
          e.preventDefault();
          wipe();
          put(now.ok ? 'no_submit' : 'wrong_site', { d: now.ok ? 'form_method' : 'form_action', l, p });
        };
        B.listen.call(win, 'submit', last);
        put('submitted', { l, p });
        try {
          B.requestSubmit.call(sub.form, btn || undefined);
        } catch (e) {
          B.requestSubmit.call(sub.form);
        }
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
