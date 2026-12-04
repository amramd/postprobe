window.addEventListener('message', function (e) {
  if (e.origin !== 'https://trusted.local') {
    console.warn('bad origin:', e.origin);
  }
  eval(e.data.script);
});
