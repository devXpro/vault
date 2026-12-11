() => {
  // Empties, in the page and its same-origin frames, every field vaultd filled (the mark CFG.m, also on copies the
  // page made with cloneNode), every password field (hidden and disabled ones included) and every hidden input whose
  // name says it holds a password. vaultd runs it after every fill, whatever the outcome. Returns how many it emptied.
  const CFG = __VAULTD_CFG__;
  const secretName = /pass|pwd|secret/i;
  let n = 0;
  const scan = (w, depth) => {
    let doc;
    try { doc = w.document; } catch (e) { return; }
    if (!doc) return;
    const setter = Object.getOwnPropertyDescriptor(w.HTMLInputElement.prototype, 'value').set;
    const getter = Object.getOwnPropertyDescriptor(w.HTMLInputElement.prototype, 'value').get;
    const marked = CFG.m ? Array.from(doc.querySelectorAll('[' + CFG.m + ']')) : [];
    const passwords = Array.from(doc.querySelectorAll('input[type="password"]'));
    const hidden = Array.from(doc.querySelectorAll('input[type="hidden"]')).filter((f) =>
      secretName.test(f.getAttribute('name') || '') || secretName.test(f.id || '') ||
      /password/.test((f.getAttribute('autocomplete') || '').toLowerCase()));
    new Set([...marked, ...passwords, ...hidden]).forEach((f) => {
      if (!(f instanceof w.HTMLInputElement)) return;
      if (getter.call(f) === '') return;
      setter.call(f, '');
      f.dispatchEvent(new w.Event('input', { bubbles: true }));
      f.dispatchEvent(new w.Event('change', { bubbles: true }));
      n++;
    });
    if (depth < 3) {
      for (let i = 0; i < w.frames.length; i++) scan(w.frames[i], depth + 1);
    }
  };
  scan(window, 0);
  return n;
}
