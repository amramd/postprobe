window.addEventListener('message', function (e) {
  if (new URL(e.origin).origin !== 'https://app.trusted.local') {
    return;
  }
  location.href = e.data.nextUrl;
});
