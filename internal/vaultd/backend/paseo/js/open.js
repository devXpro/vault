() => {
  // vaultd's login opener (docs/PROTOCOL.md §9.6 step 2). PLACEHOLDER on the v114-go branch so that the Go code
  // compiles and its tests run; the real function comes from the v114-js branch at merge. vaultd writes CFG: the
  // allowed origins (o), the word lists (w) and whether it may click (c).
  'use strict';
  const CFG = __VAULTD_CFG__;
  void CFG;
  return 'ready';
}
