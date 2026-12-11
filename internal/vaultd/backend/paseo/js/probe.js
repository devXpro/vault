() => {
  // Classifies the page after a fill: is the top page on an allowed origin, is a password field or a one-time-code
  // field visible (in the page and its same-origin frames). Booleans only.
  const CFG = __VAULTD_CFG__;
  const out = { o: false, pw: false, otp: false };
  try { out.o = CFG.o.includes(window.location.origin); } catch (e) { out.o = false; }
  const visible = (w, f) => {
    if (!f || f.disabled) return false;
    const st = w.getComputedStyle(f);
    if (st.visibility === 'hidden' || st.display === 'none') return false;
    return f.getClientRects().length > 0;
  };
  const scan = (w, depth) => {
    let doc;
    try { doc = w.document; } catch (e) { return; }
    if (!doc) return;
    const inputs = Array.from(doc.querySelectorAll('input')).filter((f) => visible(w, f));
    if (inputs.some((f) => (f.getAttribute('type') || '').toLowerCase() === 'password')) out.pw = true;
    const otp = inputs.filter((f) => {
      const ac = (f.getAttribute('autocomplete') || '').toLowerCase();
      if (ac.split(/\s+/).includes('one-time-code')) return true;
      const t = (f.getAttribute('type') || 'text').toLowerCase();
      const im = (f.getAttribute('inputmode') || '').toLowerCase();
      const ml = parseInt(f.getAttribute('maxlength') || '0', 10);
      return (t === 'text' || t === 'tel' || t === 'number') && (im === 'numeric' || t === 'number' || t === 'tel') &&
        ml > 0 && ml <= 8;
    });
    if (otp.length > 0) out.otp = true;
    if (depth < 3) {
      for (let i = 0; i < w.frames.length; i++) scan(w.frames[i], depth + 1);
    }
  };
  scan(window, 0);
  return out;
}
