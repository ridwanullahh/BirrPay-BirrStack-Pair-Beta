import { defineConfig } from 'vitest/config';

export default defineConfig({
  // css:false — vitest must never pick up a stray parent postcss.config (sandbox artifact)
  css: { postcss: false },
  test: {
    include: ['test/**/*.test.ts'],
    environment: 'node',
    testTimeout: 30000,
    hookTimeout: 30000,
    pool: 'forks',
    poolOptions: { forks: { singleFork: true } },
  },
});
