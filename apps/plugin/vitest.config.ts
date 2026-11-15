import { fileURLToPath } from 'node:url';

import { defineConfig } from 'vitest/config';

// The `obsidian` import resolves to a mock that is DOM-free: unit tests run
// in plain node, and the host-bound modules (main.ts/ui.ts) are exercised
// against recorded stubs. Live tests never touch the mock's host surface -
// they drive the plugin's own host-free modules (http/auth/state) against a
// spawned copy of the real server.

export default defineConfig({
  resolve: {
    alias: {
      obsidian: fileURLToPath(new URL('./test/mock-obsidian.ts', import.meta.url)),
    },
  },
  test: {
    environment: 'node',
    include: ['test/**/*.test.ts'],
    hookTimeout: 40_000,
    testTimeout: 30_000,
  },
});
