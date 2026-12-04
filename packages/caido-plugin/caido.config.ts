import { defineConfig } from '@caido-community/dev';
import vue from '@vitejs/plugin-vue';

export default defineConfig({
  id: 'postprobe',
  name: 'PostProbe',
  description: 'Deterministic AST-driven postMessage security auditing & JS bundle enrichment',
  version: '0.1.0',
  author: {
    name: 'PostProbe Contributors',
    url: 'https://github.com/postprobe/postprobe',
  },
  plugins: [
    {
      kind: 'backend',
      id: 'postprobe-backend',
      root: 'packages/backend',
    },
    {
      kind: 'frontend',
      id: 'postprobe-frontend',
      root: 'packages/frontend',
      backend: {
        id: 'postprobe-backend',
      },
      vite: {
        plugins: [vue()],
      },
    },
  ],
});
