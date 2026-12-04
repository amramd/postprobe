import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['verify.test.ts'],
    testTimeout: 60000,
  },
});
