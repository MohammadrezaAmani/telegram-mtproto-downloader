import { defineConfig } from 'vitest/config';
import { cloudflareTest } from '@cloudflare/vitest-plugin';

export default defineConfig({
  plugins: [
    cloudflareTest({
      // Tests run inside the real workerd runtime against the production
      // worker (src/index.ts, wrangler.jsonc) — including real Durable Object
      // bindings and real `cloudflare:sockets` TCP. Secrets for credentialed
      // tests come from .dev.vars (never committed).
      wrangler: { configPath: './wrangler.jsonc' },
      miniflare: { compatibilityFlags: ['nodejs_compat'] },
    }),
  ],
  test: {
    include: ['tests/**/*.test.ts'],
    testTimeout: 30_000,
    hookTimeout: 90_000,
  },
});
