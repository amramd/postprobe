window.addEventListener('message', function (e) {
  if (e.source && e.data && e.data.action === 'getSession') {
    e.source.postMessage(
      {
        status: 'ok',
        session_token: 'sess-secret-123',
      },
      '*'
    );
  }
});
