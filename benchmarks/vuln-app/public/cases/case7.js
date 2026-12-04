(function sendAuthBroadcast() {
  window.parent.postMessage(
    {
      type: 'auth_token',
      access_token: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig',
    },
    '*'
  );
})();
