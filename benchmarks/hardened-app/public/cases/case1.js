var ALLOWED_ORIGINS = new Set(['https://trusted.local']);

window.addEventListener('message', function (e) {
  if (!ALLOWED_ORIGINS.has(e.origin)) {
    return;
  }
  if (e.data && e.data.html) {
    document.getElementById('output').textContent = String(e.data.html);
  }
});
