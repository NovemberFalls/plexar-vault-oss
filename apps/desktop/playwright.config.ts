import { defineConfig } from "@playwright/test";
// UI regression tests against the browser preview (src/mock.ts stands in for the service). Uses the installed Edge: no browser download.
export default defineConfig({
  testDir: "tests",
  use: { baseURL: "http://localhost:1420", channel: "msedge", headless: true },
  webServer: { command: "npx vite --port 1420 --strictPort", url: "http://localhost:1420", reuseExistingServer: false, timeout: 60_000 },
  reporter: "list",
});
