import { defineConfig, devices } from "@playwright/test";

const PORT = Number(process.env.E2E_PORT ?? 3210);

/**
 * Smoke tests run against a production build (`npm run build` first) using
 * the DATABASE_URL in .env. The flow scans pasted content only, so the suite
 * never makes outbound network requests. Each test signs up its own
 * e2e+…@scanai.test account; the global teardown deletes them (their scans
 * cascade).
 */
export default defineConfig({
  testDir: "tests/e2e",
  globalTeardown: "./tests/e2e/teardown.ts",
  timeout: 60_000,
  retries: process.env.CI ? 1 : 0,
  reporter: [["list"]],
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    trace: "retain-on-failure",
    permissions: ["clipboard-read", "clipboard-write"],
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: `npx next start -p ${PORT} -H 127.0.0.1`,
    url: `http://127.0.0.1:${PORT}`,
    reuseExistingServer: !process.env.CI,
    timeout: 120_000,
    // The suite runs several scans and sign-ups within a minute.
    env: { RATE_LIMIT_SCANS_PER_MIN: "60", RATE_LIMIT_AUTH_PER_MIN: "120" },
  },
});
