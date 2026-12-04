(function sendSafeMessages() {
  window.parent.postMessage({ type: 'resize', height: 420 }, '*');
  window.parent.postMessage(
    { type: 'auth_token', access_token: 'scoped-secret' },
    'https://trusted.local'
  );
})();
