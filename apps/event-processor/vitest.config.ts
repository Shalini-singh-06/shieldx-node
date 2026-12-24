import path from 'node:path';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: {
    alias: {
      '@shieldx/database': path.resolve(__dirname, '../../packages/database/src/index.ts'),
      '@shieldx/observability': path.resolve(
        __dirname,
        '../../packages/observability/src/index.ts',
      ),
      '@shieldx/security-contracts': path.resolve(
        __dirname,
        '../../packages/security-contracts/src/index.ts',
      ),
      '@shieldx/shared-types': path.resolve(
        __dirname,
        '../../packages/shared-types/src/index.ts',
      ),
      '@shieldx/event-pipeline': path.resolve(
        __dirname,
        '../../packages/event-pipeline/src/index.ts',
      ),
    },
  },
  test: {
    environment: 'node',
  },
});
