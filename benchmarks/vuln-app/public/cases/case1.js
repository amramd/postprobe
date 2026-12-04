window.addEventListener('message', function (e) {
  if (e.data && e.data.html) {
    document.getElementById('output').innerHTML = e.data.html;
  }
});
