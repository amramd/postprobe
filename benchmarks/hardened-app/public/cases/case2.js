var ALLOWED = ['https://trusted.local', 'https://app.trusted.local'];

window.addEventListener('message', function (e) {
  if (!ALLOWED.includes(e.origin)) {
    return;
  }
  fetch('/api/transfer', {
    method: 'POST',
    body: JSON.stringify(e.data),
  });
});
