window.addEventListener('message', function (e) {
  if (e.origin === 'null' || e.origin !== 'https://trusted.local') {
    return;
  }
  localStorage.setItem('session_prefs', JSON.stringify(e.data));
});
