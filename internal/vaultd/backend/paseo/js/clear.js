() => {
  // Empties every password field of the page and its same-origin frames.
  let n = 0;
  const scan = (w, depth) => {
    let doc;
    try { doc = w.document; } catch (e) { return; }
    if (!doc) return;
    doc.querySelectorAll('input[type="password"]').forEach((f) => {
      const desc = Object.getOwnPropertyDescriptor(w.HTMLInputElement.prototype, 'value');
      desc.set.call(f, '');
      f.dispatchEvent(new Event('input', { bubbles: true }));
      n++;
    });
    if (depth < 3) {
      for (let i = 0; i < w.frames.length; i++) scan(w.frames[i], depth + 1);
    }
  };
  scan(window, 0);
  return n;
}
