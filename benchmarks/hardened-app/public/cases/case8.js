var STRICT_SET = new Set(['https://trusted.local']);

function checkOrigin(o) {
  return STRICT_SET.has(o);
}

var WidgetController = {
  prefix: '[widget]',
  onMessage: function (e) {
    if (!checkOrigin(e.origin)) {
      return;
    }
    document.getElementById('output').textContent = this.prefix + String(e.data.html);
  },
};

window.addEventListener('message', WidgetController.onMessage.bind(WidgetController));
