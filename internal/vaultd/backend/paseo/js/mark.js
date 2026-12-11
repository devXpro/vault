() => {
  // Marks the current document, so that vaultd can tell whether a navigation gave a fresh one.
  const CFG = __VAULTD_CFG__;
  if (CFG.set) { window[CFG.m] = 1; return 'set'; }
  return window[CFG.m] === 1 ? 'same' : 'fresh';
}
