window.addEventListener('message', function (e) {
  if (/https:\/\/app.trusted.local/.test(e.origin)) {
    location.href = e.data.nextUrl;
  }
});
