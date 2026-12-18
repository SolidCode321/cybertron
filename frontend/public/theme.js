/* Apply the saved theme (system / light / dark) before first paint. A file, not inline,
   so it passes the console's Content-Security-Policy (script-src 'self'). */
(function () {
  var p = 'system';
  try { p = localStorage.getItem('ct-theme') || 'system'; } catch (e) {}
  var dark = p === 'dark' || (p === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches);
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
})();
