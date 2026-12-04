window.addEventListener('message', function (e) {
  if (!/^https:\/\/(a|b)\.trusted\.local$/.test(e.origin)) {
    return;
  }
  document.getElementById('output').textContent = String(e.data.html);
});
