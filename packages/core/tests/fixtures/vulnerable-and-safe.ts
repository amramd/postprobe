export const VULNERABLE_FIXTURES = {
  pp001DomXss: `function(e) {
    document.getElementById('out').innerHTML = e.data.html;
  }`,
  pp001EvalJsonParse: `(event) => {
    const payload = JSON.parse(event.data);
    eval(payload.script);
  }`,
  pp001DestructuredParam: `({ data: d }) => {
    location.href = d.redirectUrl;
  }`,
  pp001MethodShorthand: `onMessage(e) {
    localStorage.setItem('token', e.data.token);
  }`,
  pp001MinifiedArrow: `e=>{document.body.insertAdjacentHTML('beforeend',e.data)}`,
  pp001StateActionFetch: `async (evt) => {
    await fetch('/api/transfer', { method: 'POST', body: JSON.stringify(evt.data) });
  }`,
  pp002StartsWith: `function(e) {
    if (!e.origin.startsWith('https://app.example.com')) return;
    document.body.innerHTML = e.data.html;
  }`,
  pp002EndsWith: `function(e) {
    if (!e.origin.endsWith('example.com')) return;
    location.assign(e.data.next);
  }`,
  pp002Includes: `function(e) {
    const o = e.origin;
    if (o.includes('example.com')) {
      eval(e.data.code);
    }
  }`,
  pp002IndexOf: `(e) => {
    if (e.origin.indexOf('trusted.example') !== -1) {
      window.open(e.data.url);
    }
  }`,
  pp003MissingAnchors: `(e) => {
    if (/https:\\/\\/example\\.com/.test(e.origin)) {
      document.body.innerHTML = e.data;
    }
  }`,
  pp003UnescapedDot: `(e) => {
    if (/^https:\\/\\/app.example.com$/.test(e.origin)) {
      location.href = e.data.url;
    }
  }`,
  pp003AlternationPrecedence: `(e) => {
    if (/^https:\\/\\/a\\.com|https:\\/\\/b\\.com$/.test(e.origin)) {
      document.body.innerHTML = e.data.html;
    }
  }`,
  pp003DynamicNewRegExp: `(e) => {
    const re = new RegExp('https://app.example.com');
    if (re.test(e.origin)) {
      fetch('/api/save', { method: 'POST', body: e.data });
    }
  }`,
  pp003ImplicitSearchRegex: `(e) => {
    if (e.origin.search('https://example.com') !== -1) {
      eval(e.data);
    }
  }`,
  pp003WildcardSuffix: `(e) => {
    if (/^https:\\/\\/example\\.com.*/.test(e.origin)) {
      document.write(e.data);
    }
  }`,
  pp004ExplicitNullTrust: `(e) => {
    if (e.origin === 'null') {
      localStorage.setItem('prefs', e.data);
    }
  }`,
  pp004AllowlistIncludesNull: `(e) => {
    const ALLOWED = ['https://app.example.com', 'null'];
    if (!ALLOWED.includes(e.origin)) return;
    document.body.innerHTML = e.data;
  }`,
  pp004WindowOriginWithoutNullGuard: `(e) => {
    if (e.origin !== window.origin) return;
    document.body.innerHTML = e.data;
  }`,
  pp005MissingReturn: `(e) => {
    if (e.origin !== 'https://trusted.example') {
      console.warn('Untrusted origin:', e.origin);
    }
    eval(e.data.cmd);
  }`,
  pp005UnguardedElse: `(e) => {
    if (e.origin === 'https://trusted.example') {
      console.log('ok');
    } else {
      document.body.innerHTML = e.data.html;
    }
  }`,
  pp005SwitchPartialGuard: `(e) => {
    switch (e.data.type) {
      case 'admin':
        if (e.origin !== 'https://admin.example') return;
        fetch('/admin', { method: 'POST', body: e.data.payload });
        break;
      case 'render':
        document.body.innerHTML = e.data.html;
        break;
    }
  }`,
  pp006StaticSensitiveWildcard: `(e) => {
    if (e.origin !== 'https://trusted.example') return;
    window.parent.postMessage({ access_token: 'secret-jwt', user: e.data.id }, '*');
  }`,
  pp007UnvalidatedSourceReply: `(e) => {
    e.source.postMessage({ status: 'ok', session: e.data.id }, '*');
  }`,
};

export const SAFE_BASELINES = {
  strictEquality: `(e) => {
    if (e.origin !== 'https://app.example.com') return;
    document.body.innerHTML = e.data.html;
  }`,
  arrayIncludesArgument: `(e) => {
    const ALLOWED_ORIGINS = ['https://app.example.com', 'https://admin.example.com'];
    if (!ALLOWED_ORIGINS.includes(e.origin)) return;
    document.body.innerHTML = e.data.html;
  }`,
  setHasLookup: `(e) => {
    const ALLOWED_SET = new Set(['https://app.example.com']);
    if (!ALLOWED_SET.has(e.origin)) return;
    fetch('/api/update', { method: 'POST', body: JSON.stringify(e.data) });
  }`,
  arrayIndexOfLookup: `(e) => {
    const ALLOWED = ['https://app.example.com'];
    if (ALLOWED.indexOf(e.origin) === -1) return;
    location.href = e.data.next;
  }`,
  urlNormalizedOrigin: `(e) => {
    if (new URL(e.origin).origin !== 'https://app.example.com') return;
    document.body.innerHTML = e.data.html;
  }`,
  safeGroupedRegex: `(e) => {
    if (!/^https:\\/\\/(a|b)\\.example\\.com$/.test(e.origin)) return;
    document.body.innerHTML = e.data.html;
  }`,
  safeSubdomainCharClassRegex: `(e) => {
    if (!/^https:\\/\\/[a-z0-9-]+\\.example\\.com$/.test(e.origin)) return;
    document.body.innerHTML = e.data.html;
  }`,
  safeBothAnchorsDisjunction: `(e) => {
    if (!/^https:\\/\\/a\\.com$|^https:\\/\\/b\\.com$/.test(e.origin)) return;
    location.assign(e.data.url);
  }`,
  safeNullRejectedSelfOrigin: `(e) => {
    if (e.origin === 'null') return;
    if (e.origin !== window.location.origin) return;
    document.body.innerHTML = e.data.html;
  }`,
  safeBenignTelemetryWildcard: `(e) => {
    if (e.origin !== 'https://trusted.example') return;
    window.parent.postMessage({ type: 'resize', height: 420 }, '*');
  }`,
  safeConsoleOnlyNoOrigin: `(e) => {
    console.log('received debug message', e.data);
  }`,
  safeTelemetryResizeNoOrigin: `(e) => {
    if (e.data && e.data.type === 'resize') {
      iframeResize(e.data.height);
    }
  }`,
  safeValidatedSourceReply: `(e) => {
    const ALLOWED = new Set(['https://trusted.example']);
    if (!ALLOWED.has(e.origin)) return;
    e.source.postMessage({ ack: true }, e.origin);
  }`,
  safeDestructuredOriginGuard: `({ origin: o, data: d }) => {
    const ALLOW = new Set(['https://trusted.example']);
    if (!ALLOW.has(o)) throw new Error('Forbidden');
    eval(d.code);
  }`,
  safeSwitchGuardedAtTop: `(e) => {
    if (!new Set(['https://trusted.example']).has(e.origin)) return;
    switch (e.data.type) {
      case 'a':
        document.body.innerHTML = e.data.html;
        break;
      case 'b':
        fetch('/api', { method: 'POST', body: e.data.body });
        break;
    }
  }`,
};
