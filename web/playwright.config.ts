import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: 'e2e',
  timeout: 30_000,
  use: { baseURL: 'http://127.0.0.1:4173' },
  webServer: [
    {
      command: 'cd .. && uv run python scripts/dev_api.py',
      url: 'http://127.0.0.1:8787/api/health',
      reuseExistingServer: true,
    },
    {
      command: 'npm run build && npx vite preview --host 127.0.0.1 --port 4173 --strictPort',
      url: 'http://127.0.0.1:4173',
      reuseExistingServer: true,
    },
  ],
});
