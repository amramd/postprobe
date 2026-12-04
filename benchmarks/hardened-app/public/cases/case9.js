var ALLOWED_REPLY_ORIGINS = new Set(['https://trusted.local']);

window.addEventListener('message', function (e) {
  if (!ALLOWED_REPLY_ORIGINS.has(e.origin)) {
    return;
  }
  if (e.source && e.data && e.data.action === 'getSession') {
    e.source.postMessage({ status: 'ok' }, e.origin);
  }
});
