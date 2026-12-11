() => {
  // Reads (and, once final, removes) the result slot of one fill round. Only a state word and two flags.
  const CFG = __VAULTD_CFG__;
  let v = null;
  try { v = window[CFG.s] || null; } catch (e) { v = null; }
  if (!v) {
    try {
      const j = window.sessionStorage.getItem(CFG.s);
      if (j) v = JSON.parse(j);
    } catch (e) { v = null; }
  }
  if (v && !CFG.peek && v.s !== 'armed' && v.s !== 'received') {
    try { delete window[CFG.s]; } catch (e) { /* ignore */ }
    try { window.sessionStorage.removeItem(CFG.s); } catch (e) { /* ignore */ }
  }
  return v ? { s: String(v.s), l: !!v.l, p: !!v.p } : { s: 'none', l: false, p: false };
}
