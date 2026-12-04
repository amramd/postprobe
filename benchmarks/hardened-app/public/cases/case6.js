window.addEventListener('message', function (e) {
  if (e.origin !== 'https://trusted.local') {
    console.warn('bad origin:', e.origin);
    return;
  }
  document.getElementById('output').textContent = String(e.data.label);
});
