import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CASES_DIR = path.join(__dirname, 'public', 'cases');

export const HARDENED_ROUTES = [
  { slug: 'case-1-missing-origin', script: 'case1.js', title: 'Hardened 1: Set.has strict origin' },
  { slug: 'case-2-startswith', script: 'case2.js', title: 'Hardened 2: Array.includes(e.origin)' },
  { slug: 'case-3-regex-dot-anchor', script: 'case3.js', title: 'Hardened 3: new URL(e.origin).origin' },
  { slug: 'case-4-regex-alternation', script: 'case4.js', title: 'Hardened 4: Grouped anchored RegExp' },
  { slug: 'case-5-null-origin', script: 'case5.js', title: 'Hardened 5: Explicit null rejection' },
  { slug: 'case-6-control-flow', script: 'case6.js', title: 'Hardened 6: Guard with early return' },
  { slug: 'case-7-wildcard-outgoing', script: 'case7.js', title: 'Hardened 7: Benign resize + explicit targetOrigin' },
  { slug: 'case-8-bound-and-helper', script: 'case8.js', title: 'Hardened 8: Bound handler + strict Set helper' },
  { slug: 'case-9-source-reply', script: 'case9.js', title: 'Hardened 9: Validated origin + explicit source reply' },
];

export function createHardenedApp() {
  const app = express();
  app.get('/favicon.ico', (_req, res) => res.status(204).end());

  app.use((_req, res, next) => {
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Content-Security-Policy', "default-src 'self'; frame-ancestors 'none'");
    next();
  });

  app.use('/cases', express.static(CASES_DIR));

  app.get('/', (_req, res) => {
    const links = HARDENED_ROUTES.map(
      (r) => `<li><a href="/${r.slug}">${r.title}</a></li>`
    ).join('\n');
    res.type('html').send(`<!doctype html><html><body><h1>PostProbe Hardened Benchmark</h1><ul>${links}</ul></body></html>`);
  });

  for (const route of HARDENED_ROUTES) {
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

  return app;
}

export async function startHardenedServer(port = 4102) {
  const app = createHardenedApp();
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
  const port = Number(process.env.PORT ?? 4102);
  const started = await startHardenedServer(port);
  console.log(`hardened-app listening on ${started.url}`);
}
