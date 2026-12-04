function checkOrigin(o) {
  return o.includes('trusted.local');
}

var WidgetController = {
  prefix: '[widget]',
  onMessage: function (e) {
    if (!checkOrigin(e.origin)) {
      return;
    }
    document.getElementById('output').innerHTML = this.prefix + e.data.html;
  },
};

window.addEventListener('message', WidgetController.onMessage.bind(WidgetController));
