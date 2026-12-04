window.addEventListener('message', function (e) {
  if (!e.origin.startsWith('https://trusted.local')) {
    return;
  }
  fetch('/api/transfer', {
    method: 'POST',
    body: JSON.stringify(e.data),
  });
});
