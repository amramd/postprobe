window.addEventListener('message', function (e) {
  if (/^https:\/\/a\.local|https:\/\/b\.local$/.test(e.origin)) {
    document.getElementById('output').innerHTML = e.data.html;
  }
});
