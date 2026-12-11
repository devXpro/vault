(el) => {
  // vaultd's fill function (docs/PROTOCOL.md §9.6 steps 4 and 6). vaultd writes CFG for one round: the allowed
  // origins (o), a one-time AES-256-GCM key (k, base64), the round (r), the name of the result slot (s) and the
  // label of the drop input (l). No login value is in this text: the page reads them from the file vaultd uploads
  // into the drop input, encrypted under k.
  const CFG = __VAULTD_CFG__;
  const doc = el && el.ownerDocument ? el.ownerDocument : document;
  const win = doc.defaultView;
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
  // Paseo's snapshot names an input without an aria-label, label, title or placeholder by its value: give every
  // field vaultd fills an aria-label first, so that no snapshot can show what was filled.
  const named = (f, label) => {
    if (!(f.getAttribute('aria-label') || '').trim()) f.setAttribute('aria-label', label);
  };
  const setValue = (f, v) => {
    const proto = Object.getPrototypeOf(f);
    const desc = Object.getOwnPropertyDescriptor(proto, 'value') ||
      Object.getOwnPropertyDescriptor(win.HTMLInputElement.prototype, 'value');
    desc.set.call(f, v);
    f.dispatchEvent(new Event('input', { bubbles: true }));
    f.dispatchEvent(new Event('change', { bubbles: true }));
  };
  const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

  if (!allowed()) { put('wrong_site'); return 'wrong_site'; }
  const pw0 = findPassword();
  const login0 = findLogin(pw0);
  if (!pw0 && !login0) return 'no_fields';

  const inp = doc.createElement('input');
  inp.type = 'file';
  inp.setAttribute('aria-label', CFG.l);
  inp.tabIndex = -1;
  // Off-screen but with a box and no opacity 0: Paseo's snapshot gives refs only to such elements.
  inp.style.cssText = 'position:fixed;left:-10000px;top:0;width:2px;height:2px;';
  (doc.body || doc.documentElement).appendChild(inp);
  inp.addEventListener('change', async () => {
    const file = inp.files && inp.files[0];
    inp.remove();
    if (!file) { put('error'); return; }
    let raw;
    try { raw = JSON.parse(await file.text()); } catch (e) { put('error'); return; }
    put('received');
    const set = [];
    try {
      if (!allowed()) { put('wrong_site'); return; }
      const key = await crypto.subtle.importKey('raw', b64(CFG.k), 'AES-GCM', false, ['decrypt']);
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(raw.iv) }, key, b64(raw.ct));
      raw = null;
      let c = JSON.parse(new TextDecoder().decode(pt));
      if (!allowed()) { c = null; put('wrong_site'); return; }
      const pw = findPassword();
      const login = findLogin(pw);
      let l = false;
      let p = false;
      if (login && c.u && (CFG.r === 1 || !login.value)) {
        named(login, 'Login');
        setValue(login, new TextDecoder().decode(b64(c.u)));
        set.push(login);
        l = true;
      }
      if (pw) {
        named(pw, 'Password');
        setValue(pw, new TextDecoder().decode(b64(c.p)));
        set.push(pw);
        p = true;
      }
      c = null;
      if (!l && !p) { put('no_fields'); return; }
      const sub = submitter(pw || login);
      if (sub.form && typeof sub.form.requestSubmit === 'function') {
        put('submitted', { l, p });
        sub.form.requestSubmit();
      } else if (sub.button) {
        put('submitted', { l, p });
        sub.button.click();
      } else {
        set.forEach((f) => setValue(f, ''));
        put('no_submit', { l, p });
      }
    } catch (e) {
      set.forEach((f) => { try { setValue(f, ''); } catch (e2) { /* ignore */ } });
      put('error');
    } finally {
      set.length = 0;
    }
  }, { once: true });
  put('armed');
  return 'armed';
}
