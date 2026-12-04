window.addEventListener('message', function (e) {
  if (e.origin === 'null') {
    localStorage.setItem('session_prefs', JSON.stringify(e.data));
  }
});
