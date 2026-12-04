import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CASES_DIR = path.join(__dirname, 'public', 'cases');

export const VULN_ROUTES = [
  { slug: 'case-1-missing-origin', script: 'case1.js', title: 'Case 1: Missing Origin -> DOM XSS' },
  { slug: 'case-2-startswith', script: 'case2.js', title: 'Case 2: startsWith -> fetch()' },
  { slug: 'case-3-regex-dot-anchor', script: 'case3.js', title: 'Case 3: Unescaped dot + unanchored RegExp' },
  { slug: 'case-4-regex-alternation', script: 'case4.js', title: 'Case 4: RegExp alternation precedence' },
  { slug: 'case-5-null-origin', script: 'case5.js', title: 'Case 5: Null origin trust' },
  { slug: 'case-6-control-flow', script: 'case6.js', title: 'Case 6: Guard missing return' },
  { slug: 'case-7-wildcard-outgoing', script: 'case7.js', title: 'Case 7: Wildcard "*" outgoing secret' },
  { slug: 'case-8-bound-and-helper', script: 'case8.js', title: 'Case 8: Bound handler + external helper' },
  { slug: 'case-9-source-reply', script: 'case9.js', title: 'Case 9: Unvalidated event.source reply' },
];

export function createVulnApp() {
  const app = express();
  app.get('/favicon.ico', (_req, res) => res.status(204).end());
  app.use('/cases', express.static(CASES_DIR));

  app.get('/', (_req, res) => {
    const links = VULN_ROUTES.map(
      (r) => `<li><a href="/${r.slug}">${r.title}</a></li>`
    ).join('\n');
    res.type('html').send(`<!doctype html><html><body><h1>PostProbe Vulnerable Benchmark</h1><ul>${links}</ul></body></html>`);
  });

  for (const route of VULN_ROUTES) {
    app.get(`/${route.slug}`, (_req, res) => {
      res.type('html').send(`<!doctype html>
<html>
  <head><meta charset="utf-8"><title>${route.title}</title></head>
  <body>
    <h1>${route.title}</h1>
    <div id="output"></div>
    <script src="/cases/${route.script}"></script>
  </body>
</html>`);
    });
  }

  app.get('/minified-bundle.js', (_req, res) => {
    res.type('application/javascript').send(
      `(()=>{const a=o=>o.includes("trusted.local");const b={x:1,h({origin:o,data:d}){a(o)&&(document.getElementById("output").innerHTML=d.html)}};window.addEventListener("message",b.h.bind(b));})();`
    );
  });

  app.get('/case-minified-prod', (_req, res) => {
    res.type('html').send(`<!doctype html>
<html>
  <head><meta charset="utf-8"><title>Minified Production Bundle</title></head>
  <body>
    <div id="output"></div>
    <script src="/minified-bundle.js"></script>
  </body>
</html>`);
  });

  app.get('/noise-spa.js', (_req, res) => {
    res.type('application/javascript').send(`
      // 1. Stripe vendor listener (noise)
      window.addEventListener('message', function stripeBridge(e) {
        if (e.data && e.data.__stripe) {
          document.getElementById('output').setAttribute('data-stripe', String(e.data.id));
          eval(e.data.noop);
        }
      });
      // 2. Intercom vendor listener (noise)
      window.addEventListener('message', function intercomBridge(e) {
        if (e.data && e.data['intercom-frame']) {
          document.getElementById('output').innerHTML = e.data.msg;
        }
      });
      // 3. Vite HMR listener (noise)
      window.addEventListener('message', function viteHmr(e) {
        if (e.data && e.data.type === 'vite:beforeUpdate') {
          eval(e.data.patch);
        }
      });
      // 4. Genuine vulnerable app listener (non-noise PP-001)
      window.addEventListener('message', function appEmbedHandler(e) {
        if (e.data && e.data.renderHtml) {
          document.getElementById('output').innerHTML = e.data.renderHtml;
        }
      });
    `);
  });

  app.get('/case-noise-spa', (_req, res) => {
    res.type('html').send(`<!doctype html>
<html>
  <head><meta charset="utf-8"><title>SPA Third-Party Noise Collapse</title></head>
  <body>
    <div id="output"></div>
    <script src="/noise-spa.js"></script>
  </body>
</html>`);
  });

  return app;
}

export async function startVulnServer(port = 4101) {
  const app = createVulnApp();
  return new Promise((resolve) => {
    const server = app.listen(port, '127.0.0.1', () => {
      const addr = server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : port;
      resolve({
        server,
        port: actualPort,
        url: `http://127.0.0.1:${actualPort}`,
        close: () =>
          new Promise((res, rej) => server.close((err) => (err ? rej(err) : res(undefined)))),
      });
    });
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT ?? 4101);
  const started = await startVulnServer(port);
  console.log(`vuln-app listening on ${started.url}`);
}
